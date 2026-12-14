/* Раздел «Безопасность» (только Owner): журнал входов, аудит действий,
   активные сессии (с отзывом), уведомления о новых входах, настройки.
   Журнал append-only: API редактирования/удаления записей нет. */
'use strict';

const db = require('./_lib/db');
const sec = require('./_lib/security');
const { handle, json, requireAuth } = require('./_lib/http');

module.exports = handle(async (req, res, ctx) => {
  const needElevated = req.method !== 'GET' && ctx.body.action !== 'mark_seen';
  const auth = await requireAuth(req, res, ctx, sec, { roles: ['owner'], elevated: needElevated });
  if (!auth) return;

  if (req.method === 'GET') {
    const type = ctx.query.type || 'logins';
    if (type === 'logins') {
      const attempts = await db.listAttempts(150);
      const seen = await db.getMeta('seen_login_ts');
      const unseen = attempts.filter(a => a.success && (!seen || new Date(a.created_at) > new Date(seen))).length;
      return json(res, 200, { attempts, unseen });
    }
    if (type === 'audit') return json(res, 200, { audit: await db.listAudit(200) });
    if (type === 'sessions') return json(res, 200, { sessions: await db.listSessions(null), current: auth.session.id });
    if (type === 'settings') {
      return json(res, 200, {
        settings: {
          notify_webhook: (await db.getMeta('notify_webhook')) || '',
        },
      });
    }
    return json(res, 400, { error: 'Неизвестный тип журнала.' });
  }

  if (req.method !== 'POST') return json(res, 405, { error: 'Метод не поддерживается.' });
  const { action } = ctx.body;

  if (action === 'mark_seen') {
    await db.setMeta('seen_login_ts', new Date().toISOString());
    return json(res, 200, { ok: true });
  }

  if (action === 'revoke_session') {
    const s = await db.getSession(ctx.body.id);
    if (!s) return json(res, 404, { error: 'Сессия не найдена.' });
    await db.revokeSession(ctx.body.id);
    await db.addAudit({ user_id: auth.user.id, action: 'session.revoked', details: { session: ctx.body.id, target: s.user_id }, ip: ctx.ip });
    return json(res, 200, { ok: true });
  }

  if (action === 'revoke_user_sessions') {
    await db.revokeUserSessions(ctx.body.userId, auth.session.id);
    await db.addAudit({ user_id: auth.user.id, action: 'session.revoked_all', details: { target: ctx.body.userId }, ip: ctx.ip });
    return json(res, 200, { ok: true });
  }

  if (action === 'revoke_all_others') {
    await db.revokeUserSessions(auth.user.id, auth.session.id);
    await db.addAudit({ user_id: auth.user.id, action: 'session.revoked_all_others', details: {}, ip: ctx.ip });
    return json(res, 200, { ok: true });
  }

  if (action === 'settings') {
    const webhook = String(ctx.body.notify_webhook || '').trim();
    if (webhook && !/^https:\/\//.test(webhook)) return json(res, 400, { error: 'URL уведомлений должен начинаться с https://.' });
    await db.setMeta('notify_webhook', webhook);
    await db.addAudit({ user_id: auth.user.id, action: 'security.settings', details: { notify_webhook: webhook ? 'set' : 'cleared' }, ip: ctx.ip });
    return json(res, 200, { ok: true });
  }

  return json(res, 400, { error: 'Неизвестное действие.' });
});
