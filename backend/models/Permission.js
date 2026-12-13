const mongoose = require('mongoose');

const permissionSchema = new mongoose.Schema({
  code: {
    type: String,
    required: [true, 'Mã quyền không được để trống.'],
    unique: true,
  },
  resource: {
    type: String,
    required: [true, 'Nhóm tài nguyên không được để trống.'],
  },
  action: {
    type: String,
    required: [true, 'Hành động không được để trống.'],
  },
  description: { type: String, default: '' },
});
module.exports = mongoose.model('Permission', permissionSchema);
