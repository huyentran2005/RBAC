const mongoose = require('mongoose');

const roleSchema = new mongoose.Schema(
  {
    code: {
      type: String,
      required: [true, 'Mã vai trò không được để trống.'],
      unique: true,
      trim: true,
      match: [/^[a-z][a-z0-9-]{2,49}$/, 'Mã vai trò gồm 3–50 ký tự: chữ thường, số, dấu gạch nối; bắt đầu bằng chữ.'],
      immutable: true,
    },
    name: {
      type: String,
      required: [true, 'Tên vai trò không được để trống.'],
      trim: true,
      minlength: [2, 'Tên vai trò phải có ít nhất 2 ký tự.'],
      maxlength: [100, 'Tên vai trò không được vượt quá 100 ký tự.'],
    },
    description: { type: String, default: null },
    isSystem: { type: Boolean, default: false, immutable: true },
    permissions: { type: [String], default: [] },
  },
  { timestamps: true },
);

module.exports = mongoose.model('Role', roleSchema);
