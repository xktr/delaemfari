/* Конфигурация сайта: чтение — любой сотрудник, запись — по группам полей.
   Права на поля (см. _lib/security.js CONFIG_GROUPS):
     Editor — about, reviews, portfolio;
     Admin  — Editor + phones, address, schedule, map, socials, max, prices;
     Owner  — всё.
   Сервер принимает ТОЛЬКО разрешённые роли поля — остальное молча отбрасывается. */
'use strict';

const db = require('./_lib/db');
const sec = require('./_lib/security');
const { handle, json, requireAuth } = require('./_lib/http');

module.exports = handle(async (req, res, ctx) => {
  const auth = await requireAuth(req, res, ctx, sec);
  if (!auth) return;

  const current = (await db.getConfig()) || {};

  if (req.method === 'GET') {
    return json(res, 200, { config: current, editable: sec.CONFIG_GROUPS[auth.user.role] || [] });
  }

  if (req.method !== 'PUT') return json(res, 405, { error: 'Метод не поддерживается.' });

  const incoming = ctx.body && typeof ctx.body === 'object' ? ctx.body : {};
  const editable = sec.CONFIG_GROUPS[auth.user.role] || [];
  const changed = Object.keys(incoming).filter(k => editable.includes(k));
  if (!changed.length) return json(res, 400, { error: 'Нет ни одного поля, доступного вам для изменения.' });

  const merged = sec.filterConfigForRole(auth.user.role, incoming, current);
  await db.saveConfig(merged, auth.user.id);
  await db.addAudit({ user_id: auth.user.id, action: 'config.saved', details: { keys: changed }, ip: ctx.ip });
  return json(res, 200, { ok: true, config: merged, changed });
});
