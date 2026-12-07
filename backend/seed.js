require("dotenv").config();

const mongoose = require("mongoose");
const bcrypt = require("bcryptjs");

const Permission = require("./models/Permission");
const Role = require("./models/Role");
const User = require("./models/User");

// Danh mục quyền CỐ ĐỊNH theo đề (trang 6) — đúng 10 mã, không thêm bớt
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
].map(([code, description]) => {
  const [resource, action] = code.split(":"); // "users:read" -> resource "users", action "read"
  return { code, resource, action, description };
});

const ALL_PERMISSIONS = PERMISSIONS.map((p) => p.code);

// 4 vai trò hệ thống theo ma trận quyền (trang 7) + 1 vai trò tự tạo
const ROLES = [
  {
    code: "super-admin",
    name: "Quản trị viên tối cao",
    description: "Toàn quyền hệ thống",
    isSystem: true,
    permissions: ALL_PERMISSIONS,
  },
  {
    code: "user-manager",
    name: "Quản lý người dùng",
    description: "Quản lý người dùng và gán vai trò",
    isSystem: true,
    permissions: ["users:read", "users:create", "users:update", "roles:read", "roles:assign", "permissions:read"],
  },
  {
    code: "auditor",
    name: "Kiểm toán viên",
    description: "Chỉ xem người dùng, vai trò và danh mục quyền",
    isSystem: true,
    permissions: ["users:read", "roles:read", "permissions:read"],
  },
  {
    code: "member",
    name: "Thành viên",
    description: "Người dùng thông thường, chỉ xem hồ sơ của mình",
    isSystem: true,
    permissions: [], // GET /me chỉ cần đăng nhập, không cần quyền
  },
  {
    code: "tro-giang",
    name: "Trợ giảng",
    description: "Hỗ trợ xem danh sách người dùng",
    isSystem: false, // vai trò tự tạo (yêu cầu mục 1.11)
    permissions: ["users:read", "roles:read"],
  },
];

// Dữ liệu thật (mục 1.11): bản thân đầu tiên là super-admin
const USERS = [
  {
    fullName: "Lê Quang Huy",
    email: "huy.lq225333@sis.hust.edu.vn",
    roles: ["super-admin"],
  },
  {
    fullName: "Nguyễn Hữu Dũng",
    email: "dung.nh225291@sis.hust.edu.vn",
    roles: ["user-manager"],
  },
  {
    fullName: "Lê Xuân Hòa",
    email: "hoa.lx225319@sis.hust.edu.vn",
    roles: ["auditor"],
  },
  {
    fullName: "Phạm Quốc Khánh",
    email: "khanh.pq225138@sis.hust.edu.vn",
    roles: ["member", "tro-giang"], // giữ vai trò tự tạo để T21 (xóa role đang dùng) ra 409
  },
  {
    fullName: "Trần Bá Lợi",
    email: "loi.tb225358@sis.hust.edu.vn",
    roles: ["member"], // CHỈ member: dùng cho T02, T23 (member bị 403)
  },
  // Các bạn ngồi xung quanh: vai trò member (mục 1.11)
  {
    fullName: "Vũ Quốc Anh",
    email: "anh.vq235011@sis.hust.edu.vn",
    roles: ["member"],
  },
  // 4 tài khoản riêng cho giảng viên kiểm tra bản online (mục 1.2 báo cáo)
  { fullName: "Giảng viên - Super Admin", email: "gv.admin@it4409.test", roles: ["super-admin"] },
  { fullName: "Giảng viên - User Manager", email: "gv.manager@it4409.test", roles: ["user-manager"] },
  { fullName: "Giảng viên - Auditor", email: "gv.auditor@it4409.test", roles: ["auditor"] },
  { fullName: "Giảng viên - Member", email: "gv.member@it4409.test", roles: ["member"] },
];

async function seed() {
  try {
    await mongoose.connect(process.env.MONGODB_URI);
    console.log("Connected to MongoDB");

    // Xóa sạch 3 collection rồi tạo lại -> chạy bao nhiêu lần kết quả cũng như nhau
    await Promise.all([Permission.deleteMany({}), Role.deleteMany({}), User.deleteMany({})]);
    await Promise.all([Permission.init(), Role.init(), User.init()]); // đảm bảo unique index đã tạo

    // insertMany/create chạy validator của schema (updateOne + upsert thì KHÔNG)
    await Permission.insertMany(PERMISSIONS);
    const roles = await Role.insertMany(ROLES);
    const roleId = Object.fromEntries(roles.map((r) => [r.code, r._id]));

    const password = process.env.SEED_PASSWORD || "Rbac@2026Seed!";
    const passwordHash = await bcrypt.hash(password, 10);

    // Tạo theo thứ tự NGƯỢC: danh sách mặc định sắp -createdAt (mới nhất lên đầu),
    for (const u of [...USERS].reverse()) {
      const ids = u.roles.map((code) => {
        if (!roleId[code]) throw new Error(`Role không tồn tại: ${code}`);
        return roleId[code];
      });
      await User.create({
        email: u.email,
        fullName: u.fullName,
        phone: u.phone ?? null,
        passwordHash,
        roles: ids,
      });
    }

    console.log(`Đã tạo ${PERMISSIONS.length} quyền, ${roles.length} role, ${USERS.length} người dùng.`);
    console.log(`Mật khẩu mặc định: ${password}`);
  } catch (err) {
    console.error("Seed failed:", err.message);
    process.exitCode = 1;
  } finally {
    await mongoose.disconnect();
  }
}

seed();
