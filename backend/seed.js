require("dotenv").config();
const mongoose = require("mongoose");
const bcrypt = require("bcryptjs");
const Permission = require("./models/Permission");
const Role = require("./models/Role");
const User = require("./models/User");

// ---------------- Permission (danh mục cố định) ----------------
const PERMISSIONS = [
  ["users:read", "Xem danh sách và chi tiết người dùng"],
  ["users:create", "Tạo người dùng"],
  ["users:update", "Sửa thông tin, khóa/mở khóa người dùng"],
  ["users:delete", "Xóa người dùng"],
  ["roles:read", "Xem vai trò và quyền của vai trò"],
  ["roles:create", "Tạo vai trò"],
  ["roles:update", "Sửa vai trò, thay bộ quyền của vai trò"],
  ["roles:delete", "Xóa vai trò"],
  ["roles:assign", "Gán / gỡ vai trò cho người dùng"],
  ["permissions:read", "Xem danh mục quyền"],
].map(([code, description]) => ({
  code,
  resource: code.split(":")[0],
  action: code.split(":")[1],
  description,
}));

// ---------------- Role hệ thống (theo ma trận II.1.5) ----------------
const SYSTEM_ROLES = [
  {
    code: "super-admin",
    name: "Quản trị viên tối cao",
    description: "Toàn quyền trên hệ thống",
    isSystem: true,
    permissions: PERMISSIONS.map((p) => p.code),
  },
  {
    code: "user-manager",
    name: "Quản lý người dùng",
    description: "Quản lý người dùng và gán vai trò",
    isSystem: true,
    permissions: [
      "users:read",
      "users:create",
      "users:update",
      "roles:read",
      "roles:assign",
      "permissions:read",
    ],
  },
  {
    code: "auditor",
    name: "Kiểm toán viên",
    description: "Chỉ xem người dùng, vai trò và quyền",
    isSystem: true,
    permissions: ["users:read", "roles:read", "permissions:read"],
  },
  {
    code: "member",
    name: "Thành viên",
    description: "Người dùng cơ bản, không có quyền quản trị",
    isSystem: true,
    permissions: [],
  },
];

// ---------------- Role tự tạo (không phải hệ thống) ----------------
const CUSTOM_ROLES = [
  {
    code: "tro-giang",
    name: "Trợ giảng",
    description: "Hỗ trợ xem danh sách người dùng và vai trò",
    isSystem: false,
    permissions: ["users:read", "roles:read"],
  },
];

// ---------------- Người dùng mẫu (mục 1.11) ----------------
const DEFAULT_PASSWORD = "Admin@2026";

const USERS = [
  {
    email: "hung.nm215388@sis.hust.edu.vn",
    fullName: "Nguyễn Mạnh Hùng",
    phone: null,
    roles: ["super-admin"], // bạn — MSSV 20215388
  },
  {
    email: "thanh.nd225402@sis.hust.edu.vn", // bảng không có email, suy ra theo quy ước
    fullName: "Nguyễn Đức Thành",
    phone: null,
    roles: ["user-manager"], // MSSV 20225402
  },
  {
    email: "an.lm225242@sis.hust.edu.vn",
    fullName: "Lê Minh An",
    phone: null,
    roles: ["auditor"], // MSSV 20225242
  },
  {
    email: "linh.nt225355@sis.hust.edu.vn",
    fullName: "Nguyễn Trí Linh",
    phone: null,
    roles: ["member", "tro-giang"], // MSSV 20225355 + role tự tạo
  },
  {
    email: "bach.tx215528@sis.hust.edu.vn",
    fullName: "Trần Xuân Bách",
    phone: null,
    roles: ["member"], // MSSV 20215528
  },
];

(async () => {
  try {
    await mongoose.connect(process.env.MONGODB_URI);

    // Xoá dữ liệu cũ của 3 collection rồi tạo lại
    await Promise.all([
      Permission.deleteMany({}),
      Role.deleteMany({}),
      User.deleteMany({}),
    ]);
    // Tạo unique index (unique: true chỉ là index, không phải validator)
    await Promise.all([Permission.init(), Role.init(), User.init()]);

    await Permission.insertMany(PERMISSIONS);
    const roles = await Role.insertMany([...SYSTEM_ROLES, ...CUSTOM_ROLES]);
    const roleId = Object.fromEntries(roles.map((r) => [r.code, r._id]));

    for (const u of USERS) {
      const missing = u.roles.filter((code) => !roleId[code]);
      if (missing.length) throw new Error(`Role không tồn tại: ${missing.join(", ")}`);
    }

    for (const u of USERS) {
      await User.create({
        email: u.email,
        fullName: u.fullName,
        phone: u.phone ?? null,
        passwordHash: await bcrypt.hash(DEFAULT_PASSWORD, 10),
        roles: u.roles.map((code) => roleId[code]),
      });
    }

    console.log(
      `Đã tạo ${PERMISSIONS.length} quyền, ${roles.length} role, ${USERS.length} người dùng.`
    );
    console.log(`Mật khẩu chung: ${DEFAULT_PASSWORD}`);
    for (const u of USERS) console.log(`- ${u.email} (${u.roles.join(", ")})`);
  } catch (err) {
    console.error("Seed lỗi:", err.message);
    process.exitCode = 1;
  } finally {
    await mongoose.disconnect();
  }
})();
