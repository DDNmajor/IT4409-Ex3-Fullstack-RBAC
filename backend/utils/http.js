const mongoose = require("mongoose");
const crypto = require("crypto");

// Dùng chung cho POST /users và PUT /me/password (bảng 1.4)
const PASSWORD_RE = /^(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{8,}$/;

// Gửi lỗi theo định dạng thống nhất { error: { code, message, details? } }
// details chỉ có khi lỗi gắn với từng trường
function fail(res, status, code, message, details) {
  const error = { code, message };
  if (details && details.length) error.details = details;
  return res.status(status).json({ error });
}

// Một phần tử của details: { field, issue, message }
const detail = (field, issue, message) => ({ field, issue, message });

// Lỗi cho các trường không nằm trong allow-list (chống mass assignment)
function notAllowedFields(body, allowed) {
  return Object.keys(body || {})
    .filter((k) => !allowed.includes(k))
    .map((k) => detail(k, "FIELD_NOT_ALLOWED", `Trường '${k}' không được phép gửi lên endpoint này.`));
}

// ObjectId hợp lệ VÀ đúng dạng chuỗi 24 ký tự hex (tránh CastError -> 500)
const isObjectId = (id) =>
  mongoose.isValidObjectId(id) && String(new mongoose.Types.ObjectId(id)) === String(id);

// Đọc và kiểm tra page/limit; giá trị sai -> đẩy lỗi vào details (route trả 400), KHÔNG tự sửa
function parsePaging(query, details) {
  const page = query.page === undefined ? 1 : Number(query.page);
  const limit = query.limit === undefined ? 10 : Number(query.limit);
  if (!Number.isInteger(page) || page < 1)
    details.push(detail("page", "INVALID_VALUE", "page phải là số nguyên ≥ 1."));
  if (!Number.isInteger(limit) || limit < 1 || limit > 100)
    details.push(detail("limit", "OUT_OF_RANGE", "limit phải trong khoảng 1–100."));
  return { page, limit };
}

// sort=-createdAt,fullName -> { createdAt: -1, fullName: 1 }
function parseSort(raw, allowed, details) {
  const sort = {};
  for (const part of String(raw).split(",").map((s) => s.trim()).filter(Boolean)) {
    const field = part.replace(/^-/, "");
    if (!allowed.includes(field)) {
      details.push(detail("sort", "FIELD_NOT_SORTABLE", `Không sắp xếp được theo '${field}'.`));
      continue;
    }
    sort[field] = part.startsWith("-") ? -1 : 1;
  }
  return sort;
}

// Thoát ký tự đặc biệt trước khi đưa từ khóa vào $regex
const escapeRegex = (s) => String(s).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

// totalPages tối thiểu là 1 (danh sách rỗng vẫn là "trang 1/1")
const pageMeta = (page, limit, totalItems) => ({
  page,
  limit,
  totalItems,
  totalPages: Math.max(1, Math.ceil(totalItems / limit)),
});

// ---- Biểu diễn tài nguyên: CHỈ chọn trường được phép trả ra ----
const roleSummary = (r) => ({ id: String(r._id), code: r.code, name: r.name });

function userView(u) {
  return {
    id: String(u._id),
    email: u.email,
    fullName: u.fullName,
    phone: u.phone,
    status: u.status,
    // bỏ phần tử null (role đã bị xóa) và ObjectId chưa populate
    roles: (u.roles || []).filter((r) => r && r.code).map(roleSummary),
    lastLoginAt: u.lastLoginAt,
    createdAt: u.createdAt,
    updatedAt: u.updatedAt,
  };
}

function roleView(r, userCount) {
  return {
    id: String(r._id),
    code: r.code,
    name: r.name,
    description: r.description,
    isSystem: r.isSystem,
    permissions: [...r.permissions],
    userCount,
    createdAt: r.createdAt,
    updatedAt: r.updatedAt,
  };
}

// Gửi JSON kèm ETag "mạnh" = mã băm nội dung.
function sendWithETag(req, res, body) {
  const json = JSON.stringify(body);
  const etag = `"${crypto.createHash("sha1").update(json).digest("base64url")}"`;

  res.set("Cache-Control", "private, no-cache");
  res.set("ETag", etag);

  const tags = (req.get("If-None-Match") || "")
    .split(",")
    .map((t) => t.trim().replace(/^W\//, ""));

  if (tags.includes(etag) || tags.includes("*")) {
    return res.status(304).end();
  }

  return res.type("json").send(json);
}

module.exports = {
  fail,
  detail,
  notAllowedFields,
  isObjectId,
  parsePaging,
  parseSort,
  escapeRegex,
  pageMeta,
  userView,
  roleView,
  roleSummary,
  PASSWORD_RE,
  sendWithETag,
};
