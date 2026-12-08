const express = require("express");
const AuditLog = require("../models/AuditLog");
const { authenticate, requirePermission } = require("../middleware/auth");
const { fail, detail, parsePaging, pageMeta } = require("../utils/http");

const router = express.Router();
router.use(authenticate);

const auditView = (a) => ({
  id: String(a._id),
  action: a.action,
  targetType: a.targetType,
  targetId: a.targetId,
  actorEmail: a.actorEmail,
  meta: a.meta,
  ip: a.ip,
  createdAt: a.createdAt,
});

router.get("/", requirePermission("audit:read"), async (req, res) => {
  const details = [];
  const { page, limit } = parsePaging(req.query, details);
  if (details.length)
    return fail(res, 400, "INVALID_QUERY_PARAMETER", "Tham số truy vấn không hợp lệ.", details);

  const filter = {};
  if (req.query.action !== undefined) {
    if (!String(req.query.action).trim())
      return fail(res, 400, "INVALID_QUERY_PARAMETER", "Tham số truy vấn không hợp lệ.", [
        detail("action", "INVALID_VALUE", "action không được rỗng."),
      ]);
    filter.action = String(req.query.action).trim();
  }

  const totalItems = await AuditLog.countDocuments(filter);
  const items = await AuditLog.find(filter)
    .sort({ createdAt: -1 })
    .skip((page - 1) * limit)
    .limit(limit)
    .lean();

  res.json({ data: items.map(auditView), meta: pageMeta(page, limit, totalItems) });
});

module.exports = router;