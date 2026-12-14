/* Первичная настройка: создание аккаунта Owner.
   Работает ТОЛЬКО пока в системе нет ни одного пользователя,
   после чего закрывается автоматически. Опционально — ключ SETUP_KEY. */
'use strict';

const QRCode = require('qrcode');
const db = require('./_lib/db');
const sec = require('./_lib/security');
const { handle, json } = require('./_lib/http');

module.exports = handle(async (req, res, ctx) => {
  const users = await db.countUsers();

  if (req.method === 'GET') {
    return json(res, 200, {
      needsSetup: users === 0,
      setupKeyRequired: !!process.env.SETUP_KEY,
    });
  }

  if (req.method !== 'POST') return json(res, 405, { error: 'Метод не поддерживается.' });
  if (users > 0) return json(res, 403, { error: 'Первоначальная настройка уже закрыта.' });

  const { setupKey, login, password } = ctx.body;

  if (process.env.SETUP_KEY) {
    if (!setupKey || !sec.safeEqual(setupKey, process.env.SETUP_KEY)) {
      await db.addAudit({ action: 'setup.rejected', details: { reason: 'bad setup key' }, ip: ctx.ip });
      return json(res, 403, { error: 'Неверный ключ первоначальной настройки.' });
    }
  }

  const loginOk = typeof login === 'string' && /^[a-zA-Z0-9_.-]{3,32}$/.test(login);
  if (!loginOk) return json(res, 400, { error: 'Логин: 3–32 символа, буквы/цифры/точка/дефис/подчёркивание.' });

  const pwErr = sec.checkPasswordStrength(password, login);
  if (pwErr) return json(res, 400, { error: pwErr });

  // Создаём Owner с обязательным TOTP сразу.
  const secret = sec.totpSecret();
  const codes = sec.generateBackupCodes();
  await db.createUser({
    id: sec.uuid(),
    login,
    password_hash: await sec.hashPassword(password),
    role: 'owner',
    totp_secret: sec.encryptSecret(secret),
    totp_enabled: true,
  });
  const user = await db.findUserByLogin(login);
  await db.replaceBackupCodes(user.id, codes.map(sec.backupCodeHash));
  await db.setMeta('setup_completed', '1');
  await db.addAudit({ user_id: user.id, action: 'setup.owner_created', details: { login }, ip: ctx.ip });

  return json(res, 201, {
    ok: true,
    login,
    totp: { secret, uri: sec.totpUri(login, secret), qr: await QRCode.toDataURL(sec.totpUri(login, secret)) },
    backupCodes: codes,
    warning: 'Сохраните резервные коды — они показываются только один раз. Вход всегда с паролем + Google Authenticator.',
  });
});
