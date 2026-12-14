/* Повторная проверка пароля для важных действий (step-up).
   Успешная проверка открывает «повышенный» доступ на 10 минут. */
'use strict';

const db = require('./_lib/db');
const sec = require('./_lib/security');
const { handle, json, requireAuth } = require('./_lib/http');

module.exports = handle(async (req, res, ctx) => {
  const auth = await requireAuth(req, res, ctx, sec);
  if (!auth) return;
  if (req.method !== 'POST') return json(res, 405, { error: 'Метод не поддерживается.' });

  const { password, code } = ctx.body;
  const ok = await sec.verifyPassword(String(password || ''), auth.user.password_hash);
  if (!ok) {
    await db.addAttempt({ login: auth.user.login, ip: ctx.ip, ua: ctx.ua, success: false, reason: 'reauth' });
    return json(res, 401, { error: 'Неверный пароль.' });
  }
  if (code && auth.user.totp_secret && !sec.totpVerify(code, sec.decryptSecret(auth.user.totp_secret))) {
    return json(res, 401, { error: 'Неверный код подтверждения.' });
  }

  const until = new Date(Date.now() + sec.ELEVATED_MS).toISOString();
  await db.setElevated(auth.session.id, until);
  await db.addAudit({ user_id: auth.user.id, action: 'reauth.ok', details: {}, ip: ctx.ip });
  return json(res, 200, { ok: true, elevatedUntil: until });
});
