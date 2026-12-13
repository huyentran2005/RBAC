const path = require('node:path');
require('dotenv').config({ path: path.join(__dirname, '.env'), quiet: true });
const express = require('express');

const app = express();
const port = Number(process.env.PORT || 3001);

app.disable('x-powered-by');
app.use(express.json({ limit: '100kb' }));

app.get('/healthz', (req, res) => {
  res.json({ status: 'ok' });
});

const server = app.listen(port, () => {
  console.log(`Backend RBAC đang chạy tại http://localhost:${port}`);
});

server.on('error', (error) => {
  console.error(`Không khởi động được server: ${error.message}`);
  process.exit(1);
});
