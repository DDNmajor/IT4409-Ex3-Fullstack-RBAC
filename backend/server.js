require("dotenv").config();

const express = require("express");
const mongoose = require("mongoose");
const cors = require("cors");
const { fail, detail } = require("./utils/http");

const app = express();

// CORS: chỉ cho phép các origin trong danh sách trắng (KHÔNG mở cho mọi origin).
// Origin lạ -> cb(null, false): không gửi header CORS, trình duyệt tự chặn.
// (Không ném Error: lỗi đó rơi vào error handler và thành 500.)
const allowedOrigins = (process.env.CORS_ORIGINS || "")
  .split(",")
  .map((origin) => origin.trim())
  .filter(Boolean);

app.use(cors({
  origin: (origin, cb) => cb(null, !origin || allowedOrigins.includes(origin)),
  methods: ["GET", "POST", "PUT", "PATCH", "DELETE"],
  allowedHeaders: ["Authorization", "Content-Type"],
  exposedHeaders: ["Location"], // để JS ở origin khác đọc được header Location sau 201
}));

app.use(express.json({ limit: "100kb" }));

// Routes — mở comment từng dòng khi file route tương ứng đã export router.
// (File chỉ có comment sẽ export {} -> app.use() báo "argument handler must be a function".)
app.use("/api/v1", require("./routes/auth")); // /auth/tokens, /me
// app.use("/api/v1/users", require("./routes/users"));
// app.use("/api/v1/roles", require("./routes/roles"));
// app.use("/api/v1/permissions", require("./routes/permissions"));

// 404 cho endpoint không tồn tại (JSON, không phải trang HTML mặc định)
app.use((req, res) => fail(res, 404, "ENDPOINT_NOT_FOUND", `Không có endpoint ${req.method} ${req.path}.`));

// Error handler chung (Express 5 tự chuyển lỗi của hàm async tới đây)
app.use((err, req, res, next) => {
  if (res.headersSent) return next(err);

  // Body không phải JSON hợp lệ (T24)
  if (err.type === "entity.parse.failed") {
    return fail(res, 400, "MALFORMED_JSON", "Body không phải JSON hợp lệ.");
  }

  // Lỗi validation của Mongoose -> 400 kèm details từng trường
  if (err.name === "ValidationError") {
    const details = Object.values(err.errors).map((e) =>
      detail(e.path, e.kind === "required" ? "REQUIRED" : "INVALID_VALUE", e.message)
    );
    return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);
  }

  // Trùng unique index
  if (err.code === 11000) {
    // TODO (mục 2.4): dùng err.keyPattern để trả EMAIL_ALREADY_EXISTS / ROLE_CODE_EXISTS
    return fail(res, 409, "CONFLICT", "Dữ liệu bị trùng.");
  }

  console.error(err); // chi tiết chỉ ghi log phía server, không trả ra client
  return fail(res, 500, "INTERNAL_ERROR", "Đã có lỗi phía server. Vui lòng thử lại sau.");
});

async function start() {
  try {
    await mongoose.connect(process.env.MONGODB_URI);
    console.log("Connected to MongoDB");

    const port = Number(process.env.PORT || 3001);
    app.listen(port, () => {
      console.log(`Server running on http://localhost:${port}`);
    });
  } catch (err) {
    console.error("MongoDB Error:", err.message);
    process.exit(1);
  }
}

start();
