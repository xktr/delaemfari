/* Текущая сессия: кто я, роль, CSRF-токен, статус повышенного доступа. */
'use strict';

const sec = require('./_lib/security');
const { handle, json } = require('./_lib/http');

module.exports = handle(async (req, res, ctx) => {
  const auth = await sec.verifySession(req);
  if (!auth) return json(res, 200, { user: null });
  return json(res, 200, {
    user: { login: auth.user.login, role: auth.user.role },
    csrf: sec.csrfTokenFor(auth.session.id),
    elevated: sec.isElevated(auth.session),
    loginAt: auth.session.created_at,
  });
});
