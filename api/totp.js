/* Ротация TOTP: новый секрет + новые резервные коды.
   Требует повышенного доступа (повторная проверка пароля).
   Отключение 2FA не предусмотрено — она обязательна. */
'use strict';

const QRCode = require('qrcode');
const db = require('./_lib/db');
const sec = require('./_lib/security');
const { handle, json, requireAuth } = require('./_lib/http');

module.exports = handle(async (req, res, ctx) => {
  const auth = await requireAuth(req, res, ctx, sec, { elevated: true });
  if (!auth) return;
  if (req.method !== 'POST') return json(res, 405, { error: 'Метод не поддерживается.' });

  const secret = sec.totpSecret();
  const codes = sec.generateBackupCodes();
  await db.updateUser(auth.user.id, { totp_secret: sec.encryptSecret(secret), totp_enabled: true });
  await db.replaceBackupCodes(auth.user.id, codes.map(sec.backupCodeHash));
  await db.addAudit({ user_id: auth.user.id, action: 'totp.rotated', details: {}, ip: ctx.ip });

  return json(res, 200, {
    ok: true,
    totp: { secret, uri: sec.totpUri(auth.user.login, secret), qr: await QRCode.toDataURL(sec.totpUri(auth.user.login, secret)) },
    backupCodes: codes,
    warning: 'Старый код из приложения больше не работает. Сохраните новые резервные коды — они показываются один раз.',
  });
});
