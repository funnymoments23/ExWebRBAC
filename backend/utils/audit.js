const AuditLog = require("../models/AuditLog");

async function logAudit(req, action, targetType, targetId, meta) {
  try {
    await AuditLog.create({
      actorId: req.user._id,
      actorEmail: req.user.email,
      action,
      targetType,
      targetId: String(targetId),
      meta: meta || {},
      ip: req.ip,
    });
  } catch (e) {
    console.error("Audit log failed:", e.message);   // không làm hỏng request chính
  }
}

module.exports = { logAudit };
