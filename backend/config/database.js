const path = require('node:path');
const mongoose = require('mongoose');
require('dotenv').config({ path: path.join(__dirname, '../.env'), quiet: true });

async function connectDatabase() {
  // Dùng chung kết nối cho server và lệnh seed.
  const uri = process.env.MONGODB_URI;
  if (!uri || uri.includes('<')) {
    throw new Error('Cần cấu hình MONGODB_URI trong backend/.env.');
  }
  await mongoose.connect(uri, { serverSelectionTimeoutMS: 5000 });
  console.log('Đã kết nối MongoDB.');
}

module.exports = connectDatabase;
