const express = require('express');
const mongoose = require('mongoose');
const connectDatabase = require('./config/database');

const app = express();
const port = Number(process.env.PORT || 3001);

app.disable('x-powered-by');
app.use(express.json({ limit: '100kb' }));

app.get('/healthz', (req, res) => {
  // Chỉ báo sẵn sàng khi database còn kết nối.
  const connected = mongoose.connection.readyState === 1;
  res.status(connected ? 200 : 503).json({
    status: connected ? 'ok' : 'unavailable',
    database: connected ? 'connected' : 'disconnected',
  });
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
