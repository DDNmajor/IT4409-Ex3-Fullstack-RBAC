const express = require("express");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");

const User = require("../models/User");
const { authenticate } = require("../middleware/auth");
const { fail, detail } = require("../utils/http");
const limiter = require("../utils/loginLimiter");
const router = express.Router();
const ACCESS_TTL = Number(process.env.ACCESS_TOKEN_TTL || 3600); // giây

// A1. POST /auth/tokens — đăng nhập
router.post("/auth/tokens", async (req, res) => {
  const { grantType, email, password } = req.body || {};

  const details = [];
  if (grantType !== "password") details.push(detail("grantType", "UNSUPPORTED", "grantType phải là 'password'."));
  if (!email) details.push(detail("email", "REQUIRED", "Email là bắt buộc."));
  if (!password) details.push(detail("password", "REQUIRED", "Mật khẩu là bắt buộc."));
  if (details.length) {
    return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);
  }

  const key = limiter.keyOf(req, email);
  const wait = limiter.retryAfterSec(key);

  if (wait > 0) {
    res.set("Retry-After", String(wait)); // chuẩn HTTP: số giây phải chờ
    return fail(
      res,
      429,
      "TOO_MANY_ATTEMPTS",
      `Đăng nhập sai quá nhiều lần. Vui lòng thử lại sau ${Math.ceil(wait / 60)} phút.`
    );
  }

  // Tài khoản đã xóa mềm coi như không tồn tại
  const user = await User.findOne({
    email: String(email).trim().toLowerCase(),
    status: { $ne: "deleted" },
  }).select("+passwordHash");

  // String(password): bcrypt báo lỗi nếu nhận số (vd "password": 123) -> 500
  const validPassword = user ? await bcrypt.compare(String(password), user.passwordHash) : false;

  // Sai email hay sai mật khẩu đều cùng một thông điệp (không lộ email nào tồn tại)
  if (!validPassword) {
    limiter.recordFailure(key);
    return fail(res, 401, "INVALID_CREDENTIALS", "Email hoặc mật khẩu không đúng.");
  }

  limiter.reset(key);

  // Đúng thông tin nhưng tài khoản bị khóa (BR-08)
  if (user.status === "locked") {
    return fail(res, 403, "ACCOUNT_LOCKED", "Tài khoản đã bị khóa.");
  }

  user.lastLoginAt = new Date();
  await user.save();

  // Payload CHỈ chứa sub (id người dùng) — không nhúng quyền vào token (BR-07)
  const accessToken = jwt.sign({ sub: String(user._id) }, process.env.JWT_SECRET, { expiresIn: ACCESS_TTL });

  res.set("Cache-Control", "no-store");
  return res.json({ tokenType: "Bearer", accessToken, expiresIn: ACCESS_TTL });
});

module.exports = router;
