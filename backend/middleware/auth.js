const jwt = require("jsonwebtoken");
const User = require("../models/User");
require("../models/Role"); // đăng ký model Role để populate("roles") chạy được (nếu thiếu: MissingSchemaError)
const { fail } = require("../utils/http");

// Xác thực: đọc Bearer token, kiểm tra chữ ký, nạp user và quyền hiệu lực
async function authenticate(req, res, next) {
  // "Bearer <token>", không phân biệt hoa thường, cho phép nhiều dấu cách
  const match = (req.get("Authorization") || "").match(/^Bearer\s+(.+)$/i);
  if (!match) {
    return fail(res, 401, "UNAUTHENTICATED", "Thiếu access token. Gửi header Authorization: Bearer <token>.");
  }

  // try/catch CHỈ bọc jwt.verify. Lỗi DB không được biến thành 401 (sẽ che mất lỗi thật);
  // để nó rơi xuống error handler chung -> 500 và được log.
  let payload;
  try {
    payload = jwt.verify(match[1], process.env.JWT_SECRET);
  } catch (err) {
    return err.name === "TokenExpiredError"
      ? fail(res, 401, "TOKEN_EXPIRED", "Access token đã hết hạn. Vui lòng đăng nhập lại.")
      : fail(res, 401, "INVALID_TOKEN", "Access token không hợp lệ.");
  }

  const user = await User.findById(payload.sub).populate("roles");
  // Không tồn tại, đã xóa mềm HOẶC đã bị khóa -> token không còn hiệu lực (401).
  // (403 ACCOUNT_LOCKED chỉ dùng lúc đăng nhập. Ở đây trả 401 để frontend tự đăng xuất.)
  if (!user || user.status !== "active") {
    return fail(res, 401, "INVALID_TOKEN", "Phiên đăng nhập không còn hiệu lực.");
  }

  // Quyền hiệu lực = HỢP các permission của mọi role, tra lại ở MỖI request (BR-07)
  req.user = user;
  req.permissions = new Set(user.roles.filter(Boolean).flatMap((r) => r.permissions));
  next();
}

// Phân quyền: endpoint khai báo PERMISSION cần có, không so sánh tên role
function requirePermission(...codes) {
  return (req, res, next) => {
    const missing = codes.filter((c) => !req.permissions.has(c));
    if (missing.length) {
      return fail(res, 403, "FORBIDDEN", `Bạn không có quyền thực hiện thao tác này (cần: ${missing.join(", ")}).`);
    }
    next();
  };
}

module.exports = { authenticate, requirePermission };
