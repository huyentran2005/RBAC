const fs = require('node:fs/promises');
const path = require('node:path');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const connectDatabase = require('./config/database');
const Permission = require('./models/Permission');
const Role = require('./models/Role');
const User = require('./models/User');

const permissions = [
  ['users:read', 'Xem người dùng'],
  ['users:create', 'Tạo người dùng'],
  ['users:update', 'Sửa và khóa/mở khóa người dùng'],
  ['users:delete', 'Xóa người dùng'],
  ['roles:read', 'Xem vai trò'],
  ['roles:create', 'Tạo vai trò'],
  ['roles:update', 'Sửa vai trò và bộ quyền'],
  ['roles:delete', 'Xóa vai trò'],
  ['roles:assign', 'Gán/gỡ vai trò'],
  ['permissions:read', 'Xem danh mục quyền'],
];

const roles = [
  { code: 'super-admin', name: 'Quản trị viên tối cao', isSystem: true,
    permissions: permissions.map(([code]) => code) },
  { code: 'user-manager', name: 'Quản lý người dùng', isSystem: true,
    permissions: ['users:read', 'users:create', 'users:update', 'roles:read', 'roles:assign', 'permissions:read'] },
  { code: 'auditor', name: 'Kiểm toán viên', isSystem: true,
    permissions: ['users:read', 'roles:read', 'permissions:read'] },
  { code: 'member', name: 'Thành viên', isSystem: true, permissions: [] },
  { code: 'support-staff', name: 'Hỗ trợ', isSystem: false, permissions: ['users:read'] },
];

async function loadUsers() {
  // Thông tin cá nhân đặt trong file riêng, không đưa lên Git.
  const file = path.resolve(__dirname, process.env.SEED_USERS_FILE || 'seed-users.json');
  try {
    const users = JSON.parse(await fs.readFile(file, 'utf8'));
    if (!Array.isArray(users)) throw new Error('File seed người dùng phải chứa một mảng.');
    return users;
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
    console.log('Chưa có seed-users.json: chỉ tạo quyền và vai trò.');
    return [];
  }
}

async function seed() {
  // Chỉ thêm dữ liệu còn thiếu; không xóa hoặc ghi đè tài khoản đã có.
  try {
    const users = await loadUsers();
    const password = process.env.SEED_PASSWORD || '';
    if (users.length && !/^(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{8,}$/.test(password)) {
      throw new Error('SEED_PASSWORD cần ít nhất 8 ký tự, có chữ hoa, số và ký tự đặc biệt.');
    }
    await connectDatabase();
    await Promise.all([Permission.init(), Role.init(), User.init()]);

    for (const [code, description] of permissions) {
      if (await Permission.exists({ code })) continue;
      const [resource, action] = code.split(':');
      await Permission.create({ code, resource, action, description });
    }

    const roleIds = {};
    for (const data of roles) {
      const role = await Role.findOne({ code: data.code }) || await Role.create(data);
      roleIds[data.code] = role._id;
    }

    let created = 0;
    const passwordHash = users.length ? await bcrypt.hash(password, 10) : null;
    for (const data of users) {
      const email = String(data.email || '').trim().toLowerCase();
      if (await User.exists({ email })) continue;
      const codes = [...new Set(data.roles || ['member'])];
      if (!codes.length || codes.some(code => !roleIds[code])) {
        throw new Error('Vai trò trong file seed không hợp lệ.');
      }
      await User.create({
        email,
        fullName: data.fullName,
        phone: data.phone || null,
        passwordHash,
        roles: codes.map(code => roleIds[code]),
      });
      created++;
    }

    console.log(`Seed hoàn tất: ${await Permission.countDocuments()} quyền, ${await Role.countDocuments()} vai trò, thêm ${created} người dùng.`);
  } catch (error) {
    console.error('Seed thất bại:', error.message);
    process.exitCode = 1;
  } finally {
    await mongoose.disconnect();
  }
}

seed();
