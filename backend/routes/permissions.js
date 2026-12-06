const express = require("express");
const Permission = require("../models/Permission");
const { authenticate, requirePermission } = require("../middleware/auth");
const { fail, detail, permissionView } = require("../utils/http");

const router = express.Router();
router.use(authenticate);

// ------------------------------------------------------------------
// P1. GET /permissions — danh mục quyền, lọc theo resource
// ------------------------------------------------------------------
router.get("/", requirePermission("permissions:read"), async (req, res) => {
  const { resource } = req.query;
  if (resource !== undefined && !String(resource).trim())
    return fail(res, 400, "INVALID_QUERY_PARAMETER", "Tham số truy vấn không hợp lệ.", [
      detail("resource", "INVALID_VALUE", "resource không được rỗng."),
    ]);

  const filter = resource === undefined ? {} : { resource: String(resource).trim() };
  const items = await Permission.find(filter).sort({ resource: 1, code: 1 }).lean();

  res.json({
    data: items.map(permissionView),
    meta: { totalItems: items.length },
  });
});

module.exports = router;
