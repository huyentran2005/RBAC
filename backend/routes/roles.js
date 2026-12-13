const express = require("express");
const Role = require("../models/Role");
const User = require("../models/User");
const Permission = require("../models/Permission");
const { authenticate, requirePermission } = require("../middleware/auth");
const { missingPermissions, serializeRbacWrite } = require("../utils/rbac");
const { fail, detail, notAllowedFields, isObjectId, parsePaging, parseSort,
  escapeRegex, pageMeta, roleView } = require("../utils/http");

const router = express.Router();
router.use(authenticate);

const countUsers = (roleId) => User.countDocuments({ roles: roleId, status: { $ne: "deleted" } });

async function loadRole(req, res, next) {
  const { roleId } = req.params;
  const role = isObjectId(roleId) ? await Role.findById(roleId) : null;
  if (!role) return fail(res, 404, "ROLE_NOT_FOUND", "Không tìm thấy vai trò.");
  req.role = role;
  next();
}

async function checkPermissionList(perms) {
  // Kiểm tra kiểu dữ liệu và mã quyền trong danh mục.
  if (!Array.isArray(perms) || !perms.every((p) => typeof p === "string")) {
    return { status: 400, code: "VALIDATION_ERROR", details: [
      detail("permissions", "INVALID_TYPE", "permissions phải là mảng mã quyền."),
    ] };
  }
  const known = new Set((await Permission.find({ code: { $in: perms } })).map((p) => p.code));
  const unknown = [...new Set(perms)].filter((p) => !known.has(p));
  if (unknown.length) {
    return { status: 400, code: "PERMISSION_NOT_FOUND", details: unknown.map((p) =>
      detail("permissions", "NOT_FOUND", `Quyền '${p}' không tồn tại.`)) };
  }
  return null;
}

function validateBody(body, allowed) {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return [detail("body", "INVALID_TYPE", "Body phải là đối tượng JSON.")];
  }
  const details = notAllowedFields(body, allowed);
  for (const key of ["code", "name", "description"]) {
    if (key in body && !(key === "description" && body[key] === null) && typeof body[key] !== "string") {
      details.push(detail(key, "INVALID_TYPE", key + " phải là chuỗi."));
    }
  }
  return details;
}

router.get("/", requirePermission("roles:read"), async (req, res) => {
  const q = req.query;
  const details = [];
  const { page, limit } = parsePaging(q, details);
  const sort = parseSort(q.sort || "name", ["name", "code", "createdAt"], details);
  for (const [key, value] of Object.entries(q)) {
    if (typeof value !== "string") details.push(detail(key, "INVALID_VALUE", "Tham số phải có một giá trị."));
  }
  if (details.length) return fail(res, 400, "INVALID_QUERY_PARAMETER", "Tham số truy vấn không hợp lệ.", details);
  const filter = {};
  if (q.q && q.q.trim()) {
    const re = { $regex: escapeRegex(q.q.trim()), $options: "i" };
    filter.$or = [{ name: re }, { code: re }];
  }
  const [roles, totalItems] = await Promise.all([
    Role.find(filter).sort({ ...sort, _id: 1 }).skip((page - 1) * limit).limit(limit),
    Role.countDocuments(filter),
  ]);
  const counts = await Promise.all(roles.map((r) => countUsers(r._id)));
  res.json({ data: roles.map((r, i) => roleView(r, counts[i])), meta: pageMeta(page, limit, totalItems) });
});

router.post("/", serializeRbacWrite(authenticate, requirePermission("roles:create"), async (req, res) => {
  const body = req.body ?? {};
  const details = validateBody(body, ["code", "name", "description", "permissions"]);
  if (details.length) return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);
  const permissions = "permissions" in body ? body.permissions : [];
  const error = await checkPermissionList(permissions);
  if (error) return fail(res, error.status, error.code, "Danh sách quyền không hợp lệ.", error.details);
  if (missingPermissions(permissions, req.permissions).length) {
    return fail(res, 403, "PRIVILEGE_ESCALATION", "Không thể cấp quyền mà bạn không có.");
  }
  if (body.code && await Role.exists({ code: body.code.trim() })) {
    return fail(res, 409, "ROLE_CODE_EXISTS", "Mã vai trò đã tồn tại.");
  }
  const role = await Role.create({
    code: body.code, name: body.name, description: body.description,
    permissions: [...new Set(permissions)],
  });
  res.status(201).location(`${req.baseUrl}/${role._id}`).json(roleView(role, 0));
}));

router.get("/:roleId", requirePermission("roles:read"), loadRole, async (req, res) => {
  res.json(roleView(req.role, await countUsers(req.role._id)));
});

router.patch("/:roleId", serializeRbacWrite(authenticate, requirePermission("roles:update"), loadRole, async (req, res) => {
  const body = req.body ?? {};
  const details = validateBody(body, ["name", "description"]);
  if (details.length) return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);
  for (const key of ["name", "description"]) {
    if (key in body) req.role[key] = body[key];
  }
  await req.role.save();
  res.json(roleView(req.role, await countUsers(req.role._id)));
}));

router.delete("/:roleId", serializeRbacWrite(authenticate, requirePermission("roles:delete"), loadRole, async (req, res) => {
  if (req.role.isSystem) return fail(res, 409, "SYSTEM_ROLE_PROTECTED", "Không thể xóa vai trò hệ thống.");
  if (await countUsers(req.role._id)) return fail(res, 409, "ROLE_IN_USE", "Vai trò đang được sử dụng.");
  await req.role.deleteOne();
  res.status(204).end();
}));

router.get("/:roleId/permissions", requirePermission("roles:read"), loadRole, async (req, res) => {
  const permissions = await Permission.find({ code: { $in: req.role.permissions } }).sort({ resource: 1, code: 1 });
  const data = permissions.map((p) => ({ code: p.code, resource: p.resource, action: p.action, description: p.description }));
  res.json({ data, meta: { totalItems: data.length } });
});

router.put("/:roleId/permissions", serializeRbacWrite(authenticate, requirePermission("roles:update"), loadRole, async (req, res) => {
  const body = req.body ?? {};
  const details = validateBody(body, ["permissions"]);
  if (details.length) return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);
  const error = await checkPermissionList(body.permissions);
  if (error) return fail(res, error.status, error.code, "Danh sách quyền không hợp lệ.", error.details);
  if (req.role.isSystem) return fail(res, 409, "SYSTEM_ROLE_PROTECTED", "Không thể đổi quyền của vai trò hệ thống.");

  // Kiểm tra cả quyền thêm vào và quyền bị gỡ.
  const permissions = [...new Set(body.permissions)];
  const changed = [
    ...permissions.filter((p) => !req.role.permissions.includes(p)),
    ...req.role.permissions.filter((p) => !permissions.includes(p)),
  ];
  if (missingPermissions(changed, req.permissions).length) {
    return fail(res, 403, "PRIVILEGE_ESCALATION", "Không thể thêm hoặc gỡ quyền mà bạn không có.");
  }
  req.role.permissions = permissions;
  await req.role.save();
  res.json(roleView(req.role, await countUsers(req.role._id)));
}));

module.exports = router;
