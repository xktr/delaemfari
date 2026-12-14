/* Вход: шаг 1 — логин+пароль; шаг 2 — TOTP или резервный код.
   Лимиты попыток, временные блокировки, уведомление о новом входе. */
'use strict';

const db = require('./_lib/db');
const sec = require('./_lib/security');
const { handle, json } = require('./_lib/http');

// Заглушка для выравнивания времени ответа, когда логин не найден.
const DUMMY_HASH = 'argon2id$v=19$m=65536,t=3,p=1$00000000000000000000000000000000$' + '0'.repeat(64);

async function notifyNewLogin(user, ctx) {
  const hook = await db.getMeta('notify_webhook');
  if (!hook) return;
  try {
    await fetch(hook, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ event: 'new_login', login: user.login, ip: ctx.ip, ua: ctx.ua, at: new Date().toISOString() }),
      signal: AbortSignal.timeout(5000),
    });
  } catch (e) { /* уведомление не должно ломать вход */ }
}

module.exports = handle(async (req, res, ctx) => {
  if (req.method !== 'POST') return json(res, 405, { error: 'Метод не поддерживается.' });

  /* ---------- шаг 2: код 2FA ---------- */
  if (ctx.body.temp) {
    const pre = await db.getPreauth(ctx.body.temp);
    const ageOk = pre && (Date.now() - new Date(pre.created_at).getTime()) < sec.PREAUTH_MS;
    if (!ageOk) return json(res, 401, { error: 'Второй шаг входа истёк. Начните вход заново.' });

    const user = await db.findUserById(pre.user_id);
    if (!user || user.blocked) return json(res, 401, { error: 'Учётная запись недоступна.' });

    const code = String(ctx.body.code || '');
    let ok = false, how = '';
    if (sec.totpVerify(code, sec.decryptSecret(user.totp_secret))) { ok = true; how = 'totp'; }
    else if (/^[A-F0-9]{4}-[A-F0-9]{4}$/i.test(code)) {
      ok = await db.consumeBackupCode(user.id, sec.backupCodeHash(code));
      how = 'backup';
    }

    if (!ok) {
      await db.addAttempt({ login: user.login, ip: ctx.ip, ua: ctx.ua, success: false, reason: '2fa' });
      await db.addAudit({ user_id: user.id, action: 'login.2fa_failed', details: { ip: ctx.ip }, ip: ctx.ip });
      return json(res, 401, { error: 'Неверный код подтверждения.' });
    }

    await db.deletePreauth(pre.id);
    const token = await sec.createSessionFor(user.id, ctx.ip, ctx.ua);
    sec.setSessionCookie(res, token);
    await db.updateUser(user.id, { last_login_at: new Date().toISOString() });
    await db.addAttempt({ login: user.login, ip: ctx.ip, ua: ctx.ua, success: true, reason: how });
    await db.addAudit({ user_id: user.id, action: 'login.success', details: { ip: ctx.ip, ua: ctx.ua, method: how }, ip: ctx.ip });
    await notifyNewLogin(user, ctx);
    return json(res, 200, { ok: true, login: user.login, role: user.role });
  }

  /* ---------- шаг 1: логин + пароль ---------- */
  const { login, password } = ctx.body;
  if (!login || !password) return json(res, 400, { error: 'Укажите логин и пароль.' });

  const rate = await sec.loginRateStatus(String(login), ctx.ip);
  if (rate.locked) {
    await db.addAttempt({ login: String(login), ip: ctx.ip, ua: ctx.ua, success: false, reason: 'locked' });
    return json(res, 429, { error: rate.reason, retryAfterSec: rate.retryAfterSec });
  }

  const user = await db.findUserByLogin(String(login));
  const ok = await sec.verifyPassword(String(password), user ? user.password_hash : DUMMY_HASH);

  if (!user || !ok) {
    await db.addAttempt({ login: String(login), ip: ctx.ip, ua: ctx.ua, success: false, reason: 'bad_credentials' });
    return json(res, 401, { error: 'Неверный логин или пароль.' });
  }
  if (user.blocked) {
    await db.addAttempt({ login: user.login, ip: ctx.ip, ua: ctx.ua, success: false, reason: 'blocked' });
    return json(res, 403, { error: 'Учётная запись заблокирована.' });
  }

  // Всегда второй шаг (TOTP обязателен).
  const preId = sec.randomToken(16);
  await db.createPreauth(preId, user.id);
  return json(res, 200, { need2fa: true, temp: preId });
});
