const express = require("express");
const Permission = require("../models/Permission");
const { authenticate, requirePermission } = require("../middleware/auth");
const { fail, detail } = require("../utils/http");

const router = express.Router();
router.use(authenticate);

router.get("/", requirePermission("permissions:read"), async (req, res) => {
  const { resource } = req.query;
  if (resource !== undefined && typeof resource !== "string") {
    return fail(res, 400, "INVALID_QUERY_PARAMETER", "Tham số truy vấn không hợp lệ.", [
      detail("resource", "INVALID_VALUE", "resource phải có một giá trị."),
    ]);
  }
  const filter = resource !== undefined ? { resource } : {};
  const permissions = await Permission.find(filter).sort({ resource: 1, code: 1 });
  const data = permissions.map((p) => ({ code: p.code, resource: p.resource, action: p.action, description: p.description }));
  res.json({ data, meta: { totalItems: data.length } });
});

module.exports = router;
