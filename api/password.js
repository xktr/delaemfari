/* Смена пароля текущего пользователя.
   Требует текущий пароль; остальные сессии отзываются. */
'use strict';

const db = require('./_lib/db');
const sec = require('./_lib/security');
const { handle, json, requireAuth } = require('./_lib/http');

module.exports = handle(async (req, res, ctx) => {
  const auth = await requireAuth(req, res, ctx, sec);
  if (!auth) return;
  if (req.method !== 'POST') return json(res, 405, { error: 'Метод не поддерживается.' });

  const { oldPassword, newPassword } = ctx.body;
  const ok = await sec.verifyPassword(String(oldPassword || ''), auth.user.password_hash);
  if (!ok) {
    await db.addAttempt({ login: auth.user.login, ip: ctx.ip, ua: ctx.ua, success: false, reason: 'password_change' });
    return json(res, 401, { error: 'Неверный текущий пароль.' });
  }

  const pwErr = sec.checkPasswordStrength(newPassword, auth.user.login);
  if (pwErr) return json(res, 400, { error: pwErr });

  await db.updateUser(auth.user.id, { password_hash: await sec.hashPassword(newPassword) });
  await db.revokeUserSessions(auth.user.id, auth.session.id); // все остальные сессии — вон
  await db.addAudit({ user_id: auth.user.id, action: 'password.changed', details: {}, ip: ctx.ip });
  return json(res, 200, { ok: true });
});
