const express = require("express");
const bcrypt = require("bcryptjs");
const User = require("../models/User");
const Role = require("../models/Role");
const { authenticate, requirePermission } = require("../middleware/auth");
const { missingPermissions, isLastSuperAdmin, serializeRbacWrite } = require("../utils/rbac");
const { fail, detail, notAllowedFields, isObjectId, parsePaging, parseSort,
  escapeRegex, pageMeta, userView, roleSummary } = require("../utils/http");

const router = express.Router();
const PASSWORD_RE = /^(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{8,}$/;
router.use(authenticate);

async function loadUser(req, res, next) {
  // Bỏ qua người dùng đã xóa mềm.
  const { userId } = req.params;
  const user = isObjectId(userId)
    ? await User.findOne({ _id: userId, status: { $ne: "deleted" } }).populate("roles")
    : null;
  if (!user) return fail(res, 404, "USER_NOT_FOUND", "Không tìm thấy người dùng.");
  req.target = user;
  next();
}

async function loadRole(req, res, next) {
  const { roleId } = req.params;
  const role = isObjectId(roleId) ? await Role.findById(roleId) : null;
  if (!role) return fail(res, 404, "ROLE_NOT_FOUND", "Không tìm thấy vai trò.");
  req.role = role;
  next();
}

function validateBody(body, creating) {
  // Chỉ nhận đúng trường và kiểu dữ liệu của endpoint.
  if (typeof body !== "object" || Array.isArray(body) || body === null) {
    return [detail("body", "INVALID_TYPE", "Body phải là đối tượng JSON.")];
  }
  const allowed = creating
    ? ["email", "fullName", "phone", "password", "roleIds"]
    : ["fullName", "phone", "email", "status"];
  const details = notAllowedFields(body, allowed);
  for (const key of ["email", "fullName", "phone"]) {
    if (key in body && !(key === "phone" && body[key] === null) && typeof body[key] !== "string") {
      details.push(detail(key, "INVALID_TYPE", key + " phải là chuỗi."));
    }
  }
  if (creating) {
    if (!body.password) details.push(detail("password", "REQUIRED", "Mật khẩu không được để trống."));
    else if (typeof body.password !== "string" || !PASSWORD_RE.test(body.password)) {
      details.push(detail("password", "WEAK_PASSWORD", "Mật khẩu tối thiểu 8 ký tự, có chữ hoa, chữ số và ký tự đặc biệt."));
    }
    if ("roleIds" in body && (!Array.isArray(body.roleIds) ||
        !body.roleIds.every((id) => typeof id === "string" && isObjectId(id)))) {
      details.push(detail("roleIds", "INVALID_VALUE", "roleIds phải là mảng ObjectId hợp lệ."));
    }
  } else if ("status" in body && !["active", "locked"].includes(body.status)) {
    details.push(detail("status", "INVALID_VALUE", "status chỉ nhận active hoặc locked."));
  }
  return details;
}

router.get("/", requirePermission("users:read"), async (req, res) => {
  const q = req.query;
  const details = [];
  const { page, limit } = parsePaging(q, details);
  const sort = parseSort(q.sort || "-createdAt", ["fullName", "email", "createdAt", "lastLoginAt"], details);
  for (const [key, value] of Object.entries(q)) {
    if (typeof value !== "string") details.push(detail(key, "INVALID_VALUE", "Tham số phải có một giá trị."));
  }
  if ("status" in q && !["active", "locked"].includes(q.status)) {
    details.push(detail("status", "INVALID_VALUE", "status phải là active hoặc locked."));
  }
  if ("roleId" in q && (typeof q.roleId !== "string" || !isObjectId(q.roleId))) {
    details.push(detail("roleId", "INVALID_VALUE", "roleId không hợp lệ."));
  }
  if ("q" in q && (typeof q.q !== "string" || q.q.trim().length < 2)) {
    details.push(detail("q", "INVALID_VALUE", "Từ khóa phải có ít nhất 2 ký tự."));
  }
  if (details.length) return fail(res, 400, "INVALID_QUERY_PARAMETER", "Tham số truy vấn không hợp lệ.", details);

  const filter = { status: q.status || { $ne: "deleted" } };
  if (q.roleId) filter.roles = q.roleId;
  if (q.q) {
    const re = { $regex: escapeRegex(q.q.trim()), $options: "i" };
    filter.$or = [{ fullName: re }, { email: re }];
  }
  const [items, totalItems] = await Promise.all([
    User.find(filter).sort({ ...sort, _id: 1 }).skip((page - 1) * limit).limit(limit).populate("roles"),
    User.countDocuments(filter),
  ]);
  res.json({ data: items.map(userView), meta: pageMeta(page, limit, totalItems) });
});

router.post("/", serializeRbacWrite(authenticate, requirePermission("users:create"), async (req, res) => {
  const body = req.body ?? {};
  const details = validateBody(body, true);
  if (details.length) return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);

  if ("roleIds" in body && !req.permissions.has("roles:assign")) {
    return fail(res, 403, "FORBIDDEN", "Gán role khi tạo người dùng cần quyền roles:assign.");
  }
  const roleIds = [...new Set(body.roleIds || [])];
  let roles;
  if (roleIds.length) {
    roles = await Role.find({ _id: { $in: roleIds } });
    if (roles.length !== roleIds.length) return fail(res, 400, "ROLE_NOT_FOUND", "Có role không tồn tại trong roleIds.");
    if (missingPermissions(roles.flatMap((r) => r.permissions), req.permissions).length) {
      return fail(res, 403, "PRIVILEGE_ESCALATION", "Không thể gán vai trò vượt quá quyền của bạn.");
    }
  } else {
    roles = await Role.find({ code: "member" });
    if (!roles.length) throw new Error("Chưa seed vai trò member.");
  }
  if (body.email && await User.exists({ email: body.email.trim().toLowerCase() })) {
    return fail(res, 409, "EMAIL_ALREADY_EXISTS", "Email đã được sử dụng.");
  }
  const user = await User.create({
    email: body.email, fullName: body.fullName, phone: body.phone ?? null,
    passwordHash: await bcrypt.hash(body.password, 10), roles: roles.map((r) => r._id),
  });
  await user.populate("roles");
  res.status(201).location(`${req.baseUrl}/${user._id}`).json(userView(user));
}));

router.get("/:userId", requirePermission("users:read"), loadUser, (req, res) => {
  res.json(userView(req.target));
});

router.patch("/:userId", serializeRbacWrite(authenticate, requirePermission("users:update"), loadUser, async (req, res) => {
  const body = req.body ?? {};
  const details = validateBody(body, false);
  if (details.length) return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);
  if (body.status === "locked") {
    if (String(req.target._id) === String(req.user._id)) {
      return fail(res, 403, "SELF_ACTION_FORBIDDEN", "Không thể tự khóa tài khoản.");
    }
    if (await isLastSuperAdmin(req.target)) return fail(res, 409, "LAST_SUPER_ADMIN", "Phải còn ít nhất một super-admin đang hoạt động.");
  }
  if ("email" in body && await User.exists({
    _id: { $ne: req.target._id }, email: body.email.trim().toLowerCase(),
  })) return fail(res, 409, "EMAIL_ALREADY_EXISTS", "Email đã được sử dụng.");

  // Chỉ sửa trường được gửi, giữ nguyên các trường còn lại.
  for (const key of ["fullName", "phone", "email", "status"]) {
    if (key in body) req.target[key] = body[key];
  }
  await req.target.save();
  res.json(userView(req.target));
}));

router.delete("/:userId", serializeRbacWrite(authenticate, requirePermission("users:delete"), loadUser, async (req, res) => {
  if (String(req.target._id) === String(req.user._id)) {
    return fail(res, 403, "SELF_ACTION_FORBIDDEN", "Không thể tự xóa tài khoản.");
  }
  if (await isLastSuperAdmin(req.target)) return fail(res, 409, "LAST_SUPER_ADMIN", "Phải còn ít nhất một super-admin đang hoạt động.");
  req.target.status = "deleted";
  await req.target.save();
  res.status(204).end();
}));

router.get("/:userId/roles", requirePermission("users:read"), loadUser, (req, res) => {
  const data = req.target.roles.map(roleSummary);
  res.json({ data, meta: { totalItems: data.length } });
});

router.put("/:userId/roles/:roleId", serializeRbacWrite(authenticate, requirePermission("roles:assign"), loadUser, loadRole, async (req, res) => {
  const missing = missingPermissions(req.role.permissions, req.permissions);
  if (missing.length) return fail(res, 403, "PRIVILEGE_ESCALATION", `Không thể gán role '${req.role.code}' vì bạn không có quyền: ${missing.join(", ")}.`);
  await User.updateOne({ _id: req.target._id }, { $addToSet: { roles: req.role._id } });
  res.status(204).end();
}));

router.delete("/:userId/roles/:roleId", serializeRbacWrite(authenticate, requirePermission("roles:assign"), loadUser, loadRole, async (req, res) => {
  if (String(req.target._id) === String(req.user._id)) {
    return fail(res, 403, "SELF_ACTION_FORBIDDEN", "Không thể tự gỡ vai trò.");
  }
  const missing = missingPermissions(req.role.permissions, req.permissions);
  if (missing.length) return fail(res, 403, "PRIVILEGE_ESCALATION", "Không thể gỡ vai trò vượt quá quyền của bạn.");
  if (req.role.code === "super-admin" && await isLastSuperAdmin(req.target)) {
    return fail(res, 409, "LAST_SUPER_ADMIN", "Phải còn ít nhất một super-admin đang hoạt động.");
  }
  await User.updateOne({ _id: req.target._id }, { $pull: { roles: req.role._id } });
  res.status(204).end();
}));

module.exports = router;
