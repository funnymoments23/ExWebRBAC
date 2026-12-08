const express = require("express");
const Role = require("../models/Role");
const Permission = require("../models/Permission");
const User = require("../models/User");
const { authenticate, requirePermission } = require("../middleware/auth");
const { missingPermissions } = require("../utils/rbac");
const {
  fail,
  detail,
  notAllowedFields,
  isObjectId,
  parsePaging,
  parseSort,
  escapeRegex,
  pageMeta,
  roleView,
  permissionView,
} = require("../utils/http");
const { logAudit } = require("../utils/audit");
const router = express.Router();
router.use(authenticate); // mọi endpoint dưới đây đều cần đăng nhập

// Chỉ nhận body là object thường; JSON nguyên thuỷ (string, số, mảng...) coi như rỗng
const asBody = (raw) =>
  raw && typeof raw === "object" && !Array.isArray(raw) ? raw : {};

// Middleware nạp role theo :roleId (ObjectId sai định dạng -> 404, không phải 500)
async function loadRole(req, res, next) {
  const { roleId } = req.params;
  const role = isObjectId(roleId) ? await Role.findById(roleId) : null;
  if (!role) return fail(res, 404, "ROLE_NOT_FOUND", "Không tìm thấy vai trò.");
  req.role = role;
  next();
}

// Số người dùng CHƯA bị xóa đang mang vai trò (định nghĩa userCount, mục 3.9)
const countUsersWithRole = (roleId) =>
  User.countDocuments({ status: { $ne: "deleted" }, roles: roleId });

// Tầng 1: kiểm tra CẤU TRÚC mảng mã quyền; trả null nếu sai kiểu
function readPermissionCodes(raw, details) {
  if (!Array.isArray(raw) || raw.some((c) => typeof c !== "string" || !c.trim())) {
    details.push(
      detail("permissions", "INVALID_VALUE", "permissions phải là mảng mã quyền dạng chuỗi.")
    );
    return null;
  }
  return [...new Set(raw.map((c) => c.trim()))];
}

// Tầng 2: mã nào không có trong danh mục Permission
async function unknownPermissions(codes) {
  if (!codes.length) return [];
  const found = await Permission.find({ code: { $in: codes } })
    .select("code")
    .lean();
  const existing = new Set(found.map((p) => p.code));
  return codes.filter((c) => !existing.has(c));
}

// ------------------------------------------------------------------
// R1. GET /roles — danh sách (tìm kiếm, phân trang, sắp xếp)
// ------------------------------------------------------------------
router.get("/", requirePermission("roles:read"), async (req, res) => {
  const q = req.query;
  const details = [];
  const { page, limit } = parsePaging(q, details);
  const sort = parseSort(q.sort || "name", ["name", "code", "createdAt"], details);

  const filter = {};
  if (q.q !== undefined && q.q !== "") {
    const kw = String(q.q).trim();
    if (!kw) details.push(detail("q", "INVALID_VALUE", "q không được rỗng."));
    else {
      const re = { $regex: escapeRegex(kw), $options: "i" };
      filter.$or = [{ code: re }, { name: re }];
    }
  }

  if (details.length)
    return fail(res, 400, "INVALID_QUERY_PARAMETER", "Tham số truy vấn không hợp lệ.", details);

  const [items, totalItems] = await Promise.all([
    Role.find(filter)
      .sort({ ...sort, _id: 1 }) // _id: 1 để thứ tự ổn định giữa các trang
      .skip((page - 1) * limit)
      .limit(limit),
    Role.countDocuments(filter),
  ]);

  // Đếm số người dùng của tất cả role trong trang bằng 1 aggregation
  const ids = items.map((r) => r._id);
  const counts = ids.length
    ? await User.aggregate([
        { $match: { status: { $ne: "deleted" }, roles: { $in: ids } } },
        { $unwind: "$roles" },
        { $match: { roles: { $in: ids } } },
        { $group: { _id: "$roles", n: { $sum: 1 } } },
      ])
    : [];
  const countMap = new Map(counts.map((c) => [String(c._id), c.n]));

  res.json({
    data: items.map((r) => roleView(r, countMap.get(String(r._id)) || 0)),
    meta: pageMeta(page, limit, totalItems),
  });
});

// ------------------------------------------------------------------
// R2. POST /roles — tạo vai trò
// ------------------------------------------------------------------
router.post("/", requirePermission("roles:create"), async (req, res) => {
  const body = asBody(req.body);
  const details = notAllowedFields(body, ["code", "name", "description", "permissions"]);

  if (!body.code) details.push(detail("code", "REQUIRED", "Mã role không được để trống."));
  if (!body.name) details.push(detail("name", "REQUIRED", "Tên role không được để trống."));

  const codes =
    body.permissions === undefined ? [] : readPermissionCodes(body.permissions, details);

  if (details.length)
    return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);

  // Danh sách quyền phải tồn tại trong danh mục
  const unknown = await unknownPermissions(codes);
  if (unknown.length)
    return fail(
      res,
      400,
      "PERMISSION_NOT_FOUND",
      `Danh sách quyền chứa mã không tồn tại: ${unknown.join(", ")}.`,
      [detail("permissions", "NOT_FOUND", `Quyền không tồn tại: ${unknown.join(", ")}.`)]
    );

  const code = String(body.code).trim();

  // BR-01: mã vai trò duy nhất (unique index là lưới an toàn)
  if (await Role.exists({ code }))
    return fail(res, 409, "ROLE_CODE_EXISTS", "Mã role đã tồn tại.");

  // BR-02: chỉ được cấp cho vai trò những quyền mình có
  const missing = missingPermissions(codes, req.permissions);
  if (missing.length)
    return fail(
      res,
      403,
      "PRIVILEGE_ESCALATION",
      `Không thể cấp quyền bạn không có: ${missing.join(", ")}.`
    );

  // Lỗi định dạng code/name do schema validator bắt -> error handler trả 400 VALIDATION_ERROR
  const role = await Role.create({
    code,
    name: body.name,
    description: body.description ?? null,
    permissions: codes,
  });
  await logAudit(req, "role.create", "role", role._id, { code: role.code, permissions: codes });
  res
    .status(201)
    .location(`${req.baseUrl}/${role._id}`)
    .json(roleView(role, 0));
});

// ------------------------------------------------------------------
// R3. GET /roles/:roleId — chi tiết
// ------------------------------------------------------------------
router.get("/:roleId", requirePermission("roles:read"), loadRole, async (req, res) => {
  res.json(roleView(req.role, await countUsersWithRole(req.role._id)));
});

// ------------------------------------------------------------------
// R4. PATCH /roles/:roleId — chỉ sửa name, description
// ------------------------------------------------------------------
router.patch("/:roleId", requirePermission("roles:update"), loadRole, async (req, res) => {
  const body = asBody(req.body);
  const details = notAllowedFields(body, ["name", "description"]);
  if (details.length)
    return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);

  if ("name" in body) req.role.name = body.name;
  if ("description" in body) req.role.description = body.description;

  await req.role.save(); // chạy lại validator của schema
  await logAudit(req, "role.update", "role", req.role._id, { fields: Object.keys(body) });

  res.json(roleView(req.role, await countUsersWithRole(req.role._id)));
});

// ------------------------------------------------------------------
// R5. DELETE /roles/:roleId — xóa vai trò
// ------------------------------------------------------------------
router.delete("/:roleId", requirePermission("roles:delete"), loadRole, async (req, res) => {
  // BR-05: vai trò hệ thống không được xóa
  if (req.role.isSystem)
    return fail(
      res,
      409,
      "SYSTEM_ROLE_PROTECTED",
      "Không thể xóa vai trò hệ thống."
    );

  // BR-06: không xóa vai trò đang được gán cho người dùng chưa bị xóa
  const userCount = await countUsersWithRole(req.role._id);
  if (userCount > 0)
    return fail(
      res,
      409,
      "ROLE_IN_USE",
      `Vai trò đang được gán cho ${userCount} người dùng, không thể xóa.`
    );

  await req.role.deleteOne();
  await logAudit(req, "role.delete", "role", req.role._id, { code: req.role.code });
  res.status(204).end();
});

// ------------------------------------------------------------------
// RP1. GET /roles/:roleId/permissions — quyền của vai trò
// ------------------------------------------------------------------
router.get(
  "/:roleId/permissions",
  requirePermission("roles:read"),
  loadRole,
  async (req, res) => {
    const perms = await Permission.find({ code: { $in: req.role.permissions } })
      .sort({ resource: 1, code: 1 })
      .lean();
    res.json({
      data: perms.map(permissionView),
      meta: { totalItems: perms.length },
    });
  }
);

// ------------------------------------------------------------------
// RP2. PUT /roles/:roleId/permissions — thay TOÀN BỘ bộ quyền
// ------------------------------------------------------------------
router.put(
  "/:roleId/permissions",
  requirePermission("roles:update"),
  loadRole,
  async (req, res) => {
    // BR-05: vai trò hệ thống không được đổi bộ quyền
    if (req.role.isSystem)
      return fail(
        res,
        409,
        "SYSTEM_ROLE_PROTECTED",
        "Không thể thay đổi bộ quyền của vai trò hệ thống."
      );

    const body = asBody(req.body);
    const details = notAllowedFields(body, ["permissions"]);
    if (body.permissions === undefined)
      details.push(detail("permissions", "REQUIRED", "permissions không được để trống."));

    const codes =
      body.permissions === undefined ? [] : readPermissionCodes(body.permissions, details);

    if (details.length)
      return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);

    const unknown = await unknownPermissions(codes);
    if (unknown.length)
      return fail(
        res,
        400,
        "PERMISSION_NOT_FOUND",
        `Danh sách quyền chứa mã không tồn tại: ${unknown.join(", ")}.`,
        [detail("permissions", "NOT_FOUND", `Quyền không tồn tại: ${unknown.join(", ")}.`)]
      );

    // BR-02: thêm HOẶC bớt quyền mà mình không có đều bị chặn.
    // Chỉ xét những quyền thay đổi, không phạt các quyền giữ nguyên.
    const before = new Set(req.role.permissions);
    const after = new Set(codes);
    const changed = [...new Set([...before, ...after])].filter(
      (c) => before.has(c) !== after.has(c)
    );
    const missing = missingPermissions(changed, req.permissions);
    if (missing.length)
      return fail(
        res,
        403,
        "PRIVILEGE_ESCALATION",
        `Không thể thêm/bớt quyền bạn không có: ${missing.join(", ")}.`
      );
    req.role.permissions = codes;
    await req.role.save();
    await logAudit(req, "role.permissions.update", "role", req.role._id, {
      added: changed.filter((c) => after.has(c)),
      removed: changed.filter((c) => !after.has(c)),
    });

    res.json(roleView(req.role, await countUsersWithRole(req.role._id)));
  }
);

module.exports = router;
