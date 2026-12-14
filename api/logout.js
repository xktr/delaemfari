/* Выход из системы: отзыв текущей сессии. */
'use strict';

const sec = require('./_lib/security');
const db = require('./_lib/db');
const { handle, json, requireAuth } = require('./_lib/http');

module.exports = handle(async (req, res, ctx) => {
  const auth = await requireAuth(req, res, ctx, sec);
  if (!auth) return;
  await db.revokeSession(auth.session.id);
  sec.clearSessionCookie(res);
  await db.addAudit({ user_id: auth.user.id, action: 'logout', details: {}, ip: ctx.ip });
  return json(res, 200, { ok: true });
});
