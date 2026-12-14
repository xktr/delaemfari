/* Управление пользователями — только Owner (+ повторная проверка).
   Правила: нельзя удалить/заблокировать/понизить последнего Owner;
   нельзя заблокировать или удалить самого себя. */
'use strict';

const QRCode = require('qrcode');
const db = require('./_lib/db');
const sec = require('./_lib/security');
const { handle, json, requireAuth } = require('./_lib/http');

async function ownerCount() {
  const users = await db.listUsers();
  return users.filter(u => u.role === 'owner' && !u.blocked).length;
}

module.exports = handle(async (req, res, ctx) => {
  // чтение списка — Owner; изменения — Owner + elevated
  const needElevated = req.method !== 'GET';
  const auth = await requireAuth(req, res, ctx, sec, { roles: ['owner'], elevated: needElevated });
  if (!auth) return;

  /* ---------- список ---------- */
  if (req.method === 'GET') {
    const users = await db.listUsers();
    return json(res, 200, { users });
  }

  /* ---------- создание ---------- */
  if (req.method === 'POST') {
    const { login, password, role } = ctx.body;
    if (!/^[a-zA-Z0-9_.-]{3,32}$/.test(String(login || ''))) return json(res, 400, { error: 'Логин: 3–32 символа, буквы/цифры/точка/дефис/подчёркивание.' });
    if (!['owner', 'admin', 'editor'].includes(role)) return json(res, 400, { error: 'Роль: owner, admin или editor.' });
    const pwErr = sec.checkPasswordStrength(password, login);
    if (pwErr) return json(res, 400, { error: pwErr });
    if (await db.findUserByLogin(login)) return json(res, 409, { error: 'Такой логин уже занят.' });

    const secret = sec.totpSecret();
    const codes = sec.generateBackupCodes();
    const id = sec.uuid();
    await db.createUser({ id, login, password_hash: await sec.hashPassword(password), role, totp_secret: sec.encryptSecret(secret), totp_enabled: true });
    await db.replaceBackupCodes(id, codes.map(sec.backupCodeHash));
    await db.addAudit({ user_id: auth.user.id, action: 'user.created', details: { login, role }, ip: ctx.ip });

    return json(res, 201, {
      ok: true,
      login,
      totp: { secret, uri: sec.totpUri(login, secret), qr: await QRCode.toDataURL(sec.totpUri(login, secret)) },
      backupCodes: codes,
      warning: 'Передайте пользователю логин, пароль (он должен сменить его при первой возможности) и этот QR + резервные коды. Показывается один раз.',
    });
  }

  /* ---------- изменение: роль / блокировка ---------- */
  if (req.method === 'PATCH') {
    const { id, action, role } = ctx.body;
    const target = await db.findUserById(id);
    if (!target) return json(res, 404, { error: 'Пользователь не найден.' });

    if (action === 'role') {
      if (!['owner', 'admin', 'editor'].includes(role)) return json(res, 400, { error: 'Недопустимая роль.' });
      if (target.role === 'owner' && role !== 'owner' && (await ownerCount()) <= 1) {
        return json(res, 400, { error: 'Нельзя понизить последнего владельца.' });
      }
      await db.updateUser(id, { role });
      await db.addAudit({ user_id: auth.user.id, action: 'user.role_changed', details: { login: target.login, role }, ip: ctx.ip });
      return json(res, 200, { ok: true });
    }

    if (action === 'block' || action === 'unblock') {
      const block = action === 'block';
      if (block && id === auth.user.id) return json(res, 400, { error: 'Нельзя заблокировать самого себя.' });
      if (block && target.role === 'owner' && (await ownerCount()) <= 1) {
        return json(res, 400, { error: 'Нельзя заблокировать последнего владельца.' });
      }
      await db.updateUser(id, { blocked: block });
      if (block) await db.revokeUserSessions(id, '');
      await db.addAudit({ user_id: auth.user.id, action: block ? 'user.blocked' : 'user.unblocked', details: { login: target.login }, ip: ctx.ip });
      return json(res, 200, { ok: true });
    }

    return json(res, 400, { error: 'Неизвестное действие.' });
  }

  /* ---------- удаление ---------- */
  if (req.method === 'DELETE') {
    const id = ctx.body.id;
    const target = await db.findUserById(id);
    if (!target) return json(res, 404, { error: 'Пользователь не найден.' });
    if (id === auth.user.id) return json(res, 400, { error: 'Нельзя удалить самого себя.' });
    if (target.role === 'owner' && (await ownerCount()) <= 1) {
      return json(res, 400, { error: 'Нельзя удалить последнего владельца.' });
    }
    await db.revokeUserSessions(id, '');
    await db.deleteUser(id);
    await db.addAudit({ user_id: auth.user.id, action: 'user.deleted', details: { login: target.login }, ip: ctx.ip });
    return json(res, 200, { ok: true });
  }

  return json(res, 405, { error: 'Метод не поддерживается.' });
});
