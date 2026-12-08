const express = require("express");
const bcrypt = require("bcryptjs");

const User = require("../models/User");
const { authenticate } = require("../middleware/auth");
const {
  fail,
  detail,
  notAllowedFields,
  userView,
  PASSWORD_RE,
} = require("../utils/http");

const router = express.Router();

// Mọi endpoint /me chỉ cần ĐĂNG NHẬP, không cần permission nào
router.use(authenticate);

// Hồ sơ trả về giống hệt GET /me -> frontend dùng chung một kiểu dữ liệu
const profileView = (req) => ({ ...userView(req.user), permissions: [...req.permissions].sort() });

// M1. GET /me — hồ sơ + vai trò + quyền hiệu lực (chuyển từ routes/auth.js sang)
router.get("/", (req, res) => {
  res.json(profileView(req));
});

// M2. PATCH /me — tự sửa hồ sơ: CHỈ fullName, phone
router.patch("/", async (req, res) => {
  const body = req.body || {};
  // email/status/roles KHÔNG nằm trong allow-list -> 400 FIELD_NOT_ALLOWED (không thể tự nâng quyền)
  const details = notAllowedFields(body, ["fullName", "phone"]);

  if (details.length) {
    return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);
  }

  const user = req.user; // authenticate đã nạp sẵn (roles đã populate)

  if (body.fullName !== undefined) user.fullName = body.fullName;
  if (body.phone !== undefined) user.phone = body.phone || null; // "" -> null, giống PATCH /users

  await user.save(); // validator schema chạy ở đây; sai -> error handler trả 400 VALIDATION_ERROR

  res.json(profileView(req));
});

// M3. PUT /me/password — đổi mật khẩu của chính mình
router.put("/password", async (req, res) => {
  const body = req.body || {};
  const details = notAllowedFields(body, ["currentPassword", "newPassword"]);
  const { currentPassword, newPassword } = body;

  if (!currentPassword) {
    details.push(detail("currentPassword", "REQUIRED", "Mật khẩu hiện tại là bắt buộc."));
  }

  if (!newPassword) {
    details.push(detail("newPassword", "REQUIRED", "Mật khẩu mới là bắt buộc."));
  } else if (typeof newPassword !== "string" || !PASSWORD_RE.test(newPassword)) {
    details.push(detail("newPassword", "WEAK_PASSWORD", "Mật khẩu cần ít nhất 8 ký tự, có chữ hoa, số và ký tự đặc biệt."));
  } else if (newPassword === currentPassword) {
    details.push(detail("newPassword", "SAME_AS_CURRENT", "Mật khẩu mới phải khác mật khẩu hiện tại."));
  }

  if (details.length) {
    return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);
  }

  // req.user KHÔNG có passwordHash (select: false) -> nạp lại kèm +passwordHash
  const user = await User.findById(req.user._id).select("+passwordHash");
  const ok = await bcrypt.compare(String(currentPassword), user.passwordHash);

  if (!ok) {
    // CỐ Ý trả 400 chứ không phải 401: frontend gặp 401 sẽ tự đăng xuất
    return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", [
      detail("currentPassword", "INCORRECT", "Mật khẩu hiện tại không đúng."),
    ]);
  }

  user.passwordHash = await bcrypt.hash(newPassword, 12);
  await user.save();

  res.status(204).end();
});
module.exports = router;