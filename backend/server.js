const express = require('express');
const mongoose = require('mongoose');
const connectDatabase = require('./config/database');
const cors = require('cors');
const { fail, detail } = require('./utils/http');

const app = express();
const port = Number(process.env.PORT || 3001);

app.disable('x-powered-by');
const allowed = (process.env.CORS_ORIGINS || "").split(",").map((s) => s.trim()).filter(Boolean);
app.use(cors({
  origin: (origin, cb) => cb(null, !origin || allowed.includes(origin)),
  methods: ["GET", "POST", "PUT", "PATCH", "DELETE"],
  allowedHeaders: ["Authorization", "Content-Type"],
  exposedHeaders: ["Location"],
}));
app.use(express.json({ limit: '100kb' }));

app.get('/healthz', (req, res) => {
  // Chỉ báo sẵn sàng khi database còn kết nối.
  const connected = mongoose.connection.readyState === 1;
  res.status(connected ? 200 : 503).json({
    status: connected ? 'ok' : 'unavailable',
    database: connected ? 'connected' : 'disconnected',
  });
});

app.use("/api/v1", require("./routes/auth"));
app.use("/api/v1/users", require("./routes/users"));
app.use("/api/v1/roles", require("./routes/roles"));
app.use("/api/v1/permissions", require("./routes/permissions"));

// 404 cho endpoint không tồn tại
app.use((req, res) => fail(res, 404, "ENDPOINT_NOT_FOUND", `Không có endpoint ${req.method} ${req.path}.`));

// Error handler chung
app.use((err, req, res, next) => {
  if (err.type === "entity.too.large") return fail(res, 413, "PAYLOAD_TOO_LARGE", "Body JSON không được vượt quá 100 KB.");
  if (err.type === "entity.parse.failed") return fail(res, 400, "MALFORMED_JSON", "Body không phải JSON hợp lệ.");
  if (err.name === "ValidationError") {
    const details = Object.values(err.errors).map((e) =>
      detail(e.path, e.kind === "required" ? "REQUIRED" : "INVALID_VALUE", e.message));
    return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);
  }
  if (err.code === 11000) {
    // Phân biệt trường bị trùng từ unique index.
    if (err.keyPattern?.email) return fail(res, 409, "EMAIL_ALREADY_EXISTS", "Email đã được sử dụng.");
    if (err.keyPattern?.code) return fail(res, 409, "ROLE_CODE_EXISTS", "Mã vai trò đã tồn tại.");
    return fail(res, 409, "CONFLICT", "Dữ liệu bị trùng.");
  }
  console.error(err);
  fail(res, 500, "INTERNAL_ERROR", "Đã có lỗi phía server. Vui lòng thử lại sau.");
});

async function startServer() {
  // Kết nối database trước khi nhận request.
  try {
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error('PORT phải nằm trong khoảng 1–65535.');
    }
    await connectDatabase();
    const server = app.listen(port);
    server.on('listening', () => {
      console.log(`Backend RBAC đang chạy tại http://localhost:${port}`);
    });
    server.on('error', async (error) => {
      console.error('Không mở được cổng server:', error.message);
      await mongoose.disconnect();
      process.exitCode = 1;
    });
  } catch (error) {
    console.error('Không khởi động được server:', error.message);
    await mongoose.disconnect();
    process.exitCode = 1;
  }
}

startServer();
