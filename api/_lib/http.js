/* ============================================================
   ДЕЛАЕМ ФАРЫ — обёртка HTTP-обработчиков API.
   Единая точка: заголовки безопасности, JSON-тело с лимитом,
   разбор ошибок без утечки внутренностей.
   ============================================================ */
'use strict';

function securityHeaders(res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cache-Control', 'no-store');
}

function json(res, status, obj) {
  securityHeaders(res);
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.end(JSON.stringify(obj));
}

function readBody(req, limit = 100 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > limit) { reject(new Error('Слишком большое тело запроса')); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => {
      if (!chunks.length) return resolve({});
      try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))); }
      catch (e) { reject(new Error('Некорректный JSON')); }
    });
    req.on('error', reject);
  });
}

function clientIp(req) {
  const xff = (req.headers['x-forwarded-for'] || '').split(',')[0].trim();
  return xff || req.socket.remoteAddress || '';
}

function sameOrigin(req) {
  // Дополнительная защита от CSRF: запросы на изменение — только с нашего origin.
  const origin = req.headers.origin;
  if (!origin) return true; // нет Origin (curl/одностраничные) — пропускаем, основная защита = CSRF-токен
  try {
    const host = req.headers.host || '';
    return new URL(origin).host === host;
  } catch (e) { return false; }
}

/**
 * Оборачивает обработчик: (req, res, ctx) => void
 * ctx: { ip, ua, body, method, query }
 * Обработчик сам выставляет ответ через json().
 */
function handle(fn) {
  return async function (req, res) {
    try {
      securityHeaders(res);
      const url = new URL(req.url, 'http://localhost');
      let body = {};
      if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) {
        if (!sameOrigin(req)) return json(res, 403, { error: 'Запрос с другого источника отклонён.' });
        body = await readBody(req);
      }
      const ctx = {
        ip: clientIp(req),
        ua: req.headers['user-agent'] || '',
        body,
        method: req.method,
        query: Object.fromEntries(url.searchParams),
      };
      await fn(req, res, ctx);
    } catch (e) {
      const msg = e && e.message ? e.message : 'Внутренняя ошибка';
      const known = ['Некорректный JSON', 'Слишком большое тело запроса', 'Не указан', 'Неверный', 'Пароль', 'Доступ', 'Нет прав', 'закрыт', 'Требуется', 'Не удалось', 'Слишком'];
      const safe = known.some(k => msg.includes(k)) ? msg : 'Внутренняя ошибка сервера.';
      if (process.env.DEBUG) console.error(e);
      json(res, msg === safe ? 400 : 500, { error: safe });
    }
  };
}

/** Проверка аутентификации + CSRF для изменяющих запросов. Возвращает { session, user } или null (ответ уже отправлен). */
async function requireAuth(req, res, ctx, sec, opts = {}) {
  const auth = await sec.verifySession(req);
  if (!auth) { json(res, 401, { error: 'Требуется вход в систему.' }); return null; }
  if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(ctx.method)) {
    const token = req.headers['x-csrf-token'] || '';
    if (!sec.csrfOk(auth.session.id, token)) {
      json(res, 403, { error: 'CSRF-проверка не пройдена. Обновите страницу.' });
      return null;
    }
  }
  if (opts.elevated && !sec.isElevated(auth.session)) {
    json(res, 403, { error: 'Требуется повторная проверка пароля (раздел «Безопасность» → «Подтвердить действие»).' });
    return null;
  }
  if (opts.roles && !opts.roles.includes(auth.user.role)) {
    json(res, 403, { error: 'Недостаточно прав для этого действия.' });
    return null;
  }
  return auth;
}

module.exports = { handle, json, readBody, clientIp, requireAuth, securityHeaders };
