const mongoose = require("mongoose");

// Danh mục quyền cố định, tạo bằng seed; API chỉ cho phép đọc
const permissionSchema = new mongoose.Schema({
  code: { type: String, required: true, unique: true }, // "users:read"
  resource: { type: String, required: true }, // "users"
  action: { type: String, required: true }, // "read"
  description: { type: String, default: "" },
});

module.exports = mongoose.model("Permission", permissionSchema);
