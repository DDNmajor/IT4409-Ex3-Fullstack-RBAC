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

module.exports = router;