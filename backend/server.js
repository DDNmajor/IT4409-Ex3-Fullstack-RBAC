
require("dotenv").config();

const express = require("express");
const mongoose = require("mongoose");
const cors = require("cors");
const { fail, detail } = require("./utils/http");

const app = express();
app.set("trust proxy", 1);

const allowedOrigins = (process.env.CORS_ORIGINS || "")
  .split(",")
  .map((origin) => origin.trim())
  .filter(Boolean);

app.use(cors({
  origin: (origin, cb) => cb(null, !origin || allowedOrigins.includes(origin)),
  methods: ["GET", "POST", "PUT", "PATCH", "DELETE"],
  allowedHeaders: ["Authorization", "Content-Type", "If-None-Match"],
  exposedHeaders: ["Location", "ETag", "Retry-After"], // cho JS đọc được 2 header mới
}));

app.use(express.json({ limit: "100kb" }));

// API routes
app.use("/api/v1", require("./routes/auth"));
app.use("/api/v1/me", require("./routes/me"));
app.use("/api/v1/users", require("./routes/users"));
app.use("/api/v1/roles", require("./routes/roles"));
app.use("/api/v1/permissions", require("./routes/permissions"));

// 404
app.use((req, res) =>
  fail(res, 404, "ENDPOINT_NOT_FOUND", `Không có endpoint ${req.method} ${req.path}.`)
);

// Error handler
app.use((err, req, res, next) => {
  if (res.headersSent) return next(err);

  if (err.type === "entity.parse.failed") {
    return fail(res, 400, "MALFORMED_JSON", "Body không phải JSON hợp lệ.");
  }

  if (err.name === "ValidationError") {
    const details = Object.values(err.errors).map((e) =>
      detail(
        e.path,
        e.kind === "required" ? "REQUIRED" : "INVALID_VALUE",
        e.message
      )
    );

    return fail(
      res,
      400,
      "VALIDATION_ERROR",
      "Dữ liệu đầu vào không hợp lệ.",
      details
    );
  }

  if (err.code === 11000) {
    const fields = Object.keys(err.keyPattern || {});

    if (fields.includes("email")) {
      return fail(
        res,
        409,
        "EMAIL_ALREADY_EXISTS",
        "Email đã được sử dụng."
      );
    }

    if (fields.includes("code")) {
      return fail(
        res,
        409,
        "ROLE_CODE_EXISTS",
        "Mã role đã tồn tại."
      );
    }

    return fail(res, 409, "CONFLICT", "Dữ liệu bị trùng.");
  }

  // Không xử lý CastError riêng: INVALID_ID không có trong danh sách mã lỗi của đề.
  // ID sai định dạng đã được loadUser/loadRole chặn bằng isObjectId -> 404.
  console.error(err);

  return fail(
    res,
    500,
    "INTERNAL_ERROR",
    "Đã có lỗi phía server. Vui lòng thử lại sau."
  );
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
