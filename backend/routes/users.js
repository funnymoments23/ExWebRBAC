const express = require("express");
const bcrypt = require("bcryptjs");
const User = require("../models/User");
const Role = require("../models/Role");
const { authenticate, requirePermission } = require("../middleware/auth");
const { missingPermissions, isLastSuperAdmin } = require("../utils/rbac");
const {
  fail,
  detail,
  notAllowedFields,
  isObjectId,
  parsePaging,
  parseSort,
  escapeRegex,
  pageMeta,
  userView,
  roleSummary,
} = require("../utils/http");
const { logAudit } = require("../utils/audit");
const router = express.Router();
router.use(authenticate); // mọi endpoint dưới đây đều cần đăng nhập

const PASSWORD_RE = /^(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{8,}$/;

// Middleware nạp user theo :userId (bỏ qua user đã xóa mềm)
async function loadUser(req, res, next) {
  const { userId } = req.params;
  const user = isObjectId(userId)
    ? await User.findOne({ _id: userId, status: { $ne: "deleted" } }).populate("roles")
    : null;
  if (!user) return fail(res, 404, "USER_NOT_FOUND", "Không tìm thấy người dùng.");
  req.target = user;
  next();
}

// Middleware nạp role theo :roleId
async function loadRole(req, res, next) {
  const { roleId } = req.params;
  const role = isObjectId(roleId) ? await Role.findById(roleId) : null;
  if (!role) return fail(res, 404, "ROLE_NOT_FOUND", "Không tìm thấy vai trò.");
  req.role = role;
  next();
}

// ------------------------------------------------------------------
// U1. GET /users — danh sách (tìm kiếm, lọc, phân trang)
// ------------------------------------------------------------------
router.get("/", requirePermission("users:read"), async (req, res) => {
  const q = req.query;
  const details = [];
  const { page, limit } = parsePaging(q, details);
  const sort = parseSort(q.sort || "-createdAt", ["fullName", "email", "createdAt", "lastLoginAt"], details);

  if (q.status && !["active", "locked"].includes(q.status))
    details.push(detail("status", "INVALID_VALUE", "status phải là active hoặc locked."));
  if (q.roleId && !isObjectId(q.roleId))
    details.push(detail("roleId", "INVALID_VALUE", "roleId phải là ObjectId hợp lệ."));
  if (q.q !== undefined && String(q.q).trim().length < 2)
    details.push(detail("q", "INVALID_VALUE", "q phải có ít nhất 2 ký tự."));

  if (details.length)
    return fail(res, 400, "INVALID_QUERY_PARAMETER", "Tham số truy vấn không hợp lệ.", details);

  const filter = { status: q.status || { $ne: "deleted" } };
  if (q.roleId) filter.roles = q.roleId; // mảng chứa phần tử roleId
  if (q.q) {
    const re = { $regex: escapeRegex(String(q.q).trim()), $options: "i" };
    filter.$or = [{ fullName: re }, { email: re }];
  }

  const [items, totalItems] = await Promise.all([
    User.find(filter)
      .sort({ ...sort, _id: 1 }) // _id: 1 để thứ tự ổn định giữa các trang
      .skip((page - 1) * limit)
      .limit(limit)
      .populate("roles"),
    User.countDocuments(filter),
  ]);

  res.json({ data: items.map(userView), meta: pageMeta(page, limit, totalItems) });
});

// ------------------------------------------------------------------
// U2. POST /users — tạo người dùng
// ------------------------------------------------------------------
router.post("/", requirePermission("users:create"), async (req, res) => {
  const body = req.body || {};
  // 1. Allow-list: chỉ nhận các trường này
  const details = notAllowedFields(body, ["email", "fullName", "phone", "password", "roleIds"]);
  if (!body.password)
    details.push(detail("password", "REQUIRED", "Mật khẩu không được để trống."));
  else if (!PASSWORD_RE.test(body.password))
    details.push(
      detail(
        "password",
        "WEAK_PASSWORD",
        "Mật khẩu tối thiểu 8 ký tự, có chữ hoa, chữ số và ký tự đặc biệt."
      )
    );

  // roleIds (nếu có) phải là mảng ObjectId hợp lệ
  let roleIds = [];
  if (body.roleIds !== undefined) {
    if (
      !Array.isArray(body.roleIds) ||
      !body.roleIds.every((id) => typeof id === "string" && isObjectId(id))
    ) {
      details.push(
        detail("roleIds", "INVALID_VALUE", "roleIds phải là mảng các ObjectId hợp lệ.")
      );
    } else {
      roleIds = [...new Set(body.roleIds)];
    }
  }

  if (details.length)
    return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);

  // 2. Vai trò: có roleIds -> cần roles:assign, mọi role phải tồn tại, không vượt quyền người gọi
  let roles;
  if (roleIds.length) {
    if (!req.permissions.has("roles:assign"))
      return fail(res, 403, "FORBIDDEN", "Gán role khi tạo người dùng cần quyền roles:assign.");

    roles = await Role.find({ _id: { $in: roleIds } });
    if (roles.length !== roleIds.length)
      return fail(res, 400, "ROLE_NOT_FOUND", "Có role không tồn tại trong roleIds.");

    const missing = missingPermissions(roles.flatMap((r) => r.permissions), req.permissions);
    if (missing.length)
      return fail(
        res,
        403,
        "PRIVILEGE_ESCALATION",
        `Không thể gán vai trò vì bạn không có quyền: ${missing.join(", ")}.`
      );
  } else {
    roles = await Role.find({ code: "member" }); // mặc định
  }

  // 3. Email trùng -> 409 (unique index là lưới an toàn)
  if (body.email) {
    const email = String(body.email).trim().toLowerCase();
    if (await User.exists({ email }))
      return fail(res, 409, "EMAIL_ALREADY_EXISTS", "Email đã được sử dụng.");
  }

  // 4. Tạo — lỗi validation của schema được error handler chuyển thành 400
  const user = await User.create({
    email: body.email,
    fullName: body.fullName,
    phone: body.phone ?? null,
    passwordHash: await bcrypt.hash(body.password, 10),
    roles: roles.map((r) => r._id),
  });
  await user.populate("roles");
  await logAudit(req, "user.create", "user", user._id, { email: user.email, roleCodes: roles.map((r) => r.code) });
  res.status(201).location(`${req.baseUrl}/${user._id}`).json(userView(user));
});

// ------------------------------------------------------------------
// U3. GET /users/:userId — chi tiết
// ------------------------------------------------------------------
router.get("/:userId", requirePermission("users:read"), loadUser, (req, res) => {
  res.json(userView(req.target));
});

// ------------------------------------------------------------------
// U4. PATCH /users/:userId — cập nhật một phần, khóa/mở khóa
// ------------------------------------------------------------------
router.patch("/:userId", requirePermission("users:update"), loadUser, async (req, res) => {
  const body = req.body || {};
  const details = notAllowedFields(body, ["fullName", "phone", "email", "status"]);

  if (body.status !== undefined && !["active", "locked"].includes(body.status))
    details.push(detail("status", "INVALID_VALUE", "status chỉ nhận active hoặc locked."));

  if (details.length)
    return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);

  const isSelf = String(req.target._id) === String(req.user._id);

  // BR-03: không tự khóa chính mình
  if (isSelf && body.status === "locked")
    return fail(res, 403, "SELF_ACTION_FORBIDDEN", "Bạn không thể tự khóa tài khoản của mình.");

  // BR-04: không khóa super-admin active cuối cùng
  if (body.status === "locked" && (await isLastSuperAdmin(req.target)))
    return fail(
      res,
      409,
      "LAST_SUPER_ADMIN",
      "Không thể khóa quản trị viên tối cao cuối cùng của hệ thống."
    );

  // Đổi email sang email đã tồn tại -> 409
  if (body.email !== undefined) {
    const email = String(body.email).trim().toLowerCase();
    if (await User.exists({ email, _id: { $ne: req.target._id } }))
      return fail(res, 409, "EMAIL_ALREADY_EXISTS", "Email đã được sử dụng.");
  }

  // Chỉ gán những trường có trong body, rồi save() để validator chạy lại
  for (const k of ["fullName", "phone", "email", "status"]) if (k in body) req.target[k] = body[k];
  await req.target.save();
  const action =
    body.status === "locked" ? "user.lock" : body.status === "active" ? "user.unlock" : "user.update";
  await logAudit(req, action, "user", req.target._id, { changes: Object.keys(body) });
  res.json(userView(req.target));
});

// ------------------------------------------------------------------
// U5. DELETE /users/:userId — xóa mềm
// ------------------------------------------------------------------
router.delete("/:userId", requirePermission("users:delete"), loadUser, async (req, res) => {
  if (String(req.target._id) === String(req.user._id))
    return fail(res, 403, "SELF_ACTION_FORBIDDEN", "Bạn không thể tự xóa tài khoản của mình.");

  if (await isLastSuperAdmin(req.target))
    return fail(
      res,
      409,
      "LAST_SUPER_ADMIN",
      "Không thể xóa quản trị viên tối cao cuối cùng của hệ thống."
    );

  req.target.status = "deleted";
  await req.target.save();
  await logAudit(req, "user.delete", "user", req.target._id, { email: req.target.email });
  res.status(204).end();
});

// ------------------------------------------------------------------
// UR1. GET /users/:userId/roles — vai trò của người dùng
// ------------------------------------------------------------------
router.get("/:userId/roles", requirePermission("users:read"), loadUser, (req, res) => {
  const roles = req.target.roles.map(roleSummary);
  res.json({ data: roles, meta: { totalItems: roles.length } });
});

// ------------------------------------------------------------------
// UR2. PUT /users/:userId/roles/:roleId — gán vai trò (idempotent)
// ------------------------------------------------------------------
router.put(
  "/:userId/roles/:roleId",
  requirePermission("roles:assign"),
  loadUser,
  loadRole,
  async (req, res) => {
    const missing = missingPermissions(req.role.permissions, req.permissions);
    if (missing.length)
      return fail(
        res,
        403,
        "PRIVILEGE_ESCALATION",
        `Không thể gán role '${req.role.code}' vì bạn không có quyền: ${missing.join(", ")}.`
      );
    await User.updateOne({ _id: req.target._id }, { $addToSet: { roles: req.role._id } });
    await logAudit(req, "user.role.assign", "user", req.target._id, { roleCode: req.role.code });
    res.status(204).end();
  }
);

// ------------------------------------------------------------------
// UR3. DELETE /users/:userId/roles/:roleId — gỡ vai trò (idempotent)
// ------------------------------------------------------------------
router.delete(
  "/:userId/roles/:roleId",
  requirePermission("roles:assign"),
  loadUser,
  loadRole,
  async (req, res) => {
    // BR-03: không tự gỡ vai trò của chính mình
    if (String(req.target._id) === String(req.user._id))
      return fail(res, 403, "SELF_ACTION_FORBIDDEN", "Bạn không thể tự gỡ vai trò của mình.");

    const missing = missingPermissions(req.role.permissions, req.permissions);
    if (missing.length)
      return fail(
        res,
        403,
        "PRIVILEGE_ESCALATION",
        `Không thể gỡ role '${req.role.code}' vì bạn không có quyền: ${missing.join(", ")}.`
      );

    // BR-04: không gỡ super-admin khỏi super-admin active cuối cùng
    if (req.role.code === "super-admin" && (await isLastSuperAdmin(req.target)))
      return fail(
        res,
        409,
        "LAST_SUPER_ADMIN",
        "Không thể gỡ quản trị viên tối cao cuối cùng của hệ thống."
      );

    await User.updateOne({ _id: req.target._id }, { $pull: { roles: req.role._id } });
    await logAudit(req, "user.role.unassign", "user", req.target._id, { roleCode: req.role.code });
    res.status(204).end();
  }
);

module.exports = router;
