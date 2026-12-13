const mongoose = require('mongoose');

const userSchema = new mongoose.Schema(
  {
    email: {
      type: String,
      required: [true, 'Email không được để trống.'],
      unique: true,
      trim: true,
      lowercase: true,
      match: [/^\S+@\S+\.\S+$/, 'Email không đúng định dạng.'],
    },
    fullName: {
      type: String,
      required: [true, 'Họ tên không được để trống.'],
      trim: true,
      minlength: [2, 'Họ tên phải có ít nhất 2 ký tự.'],
      maxlength: [100, 'Họ tên không được vượt quá 100 ký tự.'],
    },
    phone: {
      type: String,
      default: null,
      match: [/^\+[1-9]\d{7,14}$/, 'Số điện thoại phải theo E.164, ví dụ +84912345678.'],
    },
    passwordHash: {
      type: String,
      required: [true, 'Mật khẩu đã băm không được để trống.'],
      // Không lấy hash trong truy vấn mặc định.
      select: false,
    },
    status: {
      type: String,
      enum: {
        values: ['active', 'locked', 'deleted'],
        message: 'Trạng thái chỉ nhận active, locked hoặc deleted.',
      },
      default: 'active',
    },
    // Lưu ID các vai trò của tài khoản.
    roles: [{ type: mongoose.Schema.Types.ObjectId, ref: 'Role' }],
    lastLoginAt: { type: Date, default: null },
  },
  { timestamps: true },
);
module.exports = mongoose.model('User', userSchema);
