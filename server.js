/* Локальный тестовый сервер: статика сайта + /api/* (как на Vercel).
   Запуск: npm run dev  →  http://localhost:8090
   В продакшене этот файл не используется (Vercel Functions + CDN). */
'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');

const PORT = process.env.PORT || 8090;
const ROOT = __dirname;

  const ROUTES = ['setup', 'login', 'logout', 'session', 'reauth', 'password', 'totp', 'users', 'config', 'security', 'public-config'];
const MIME = {
  '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8',
  '.json': 'application/json', '.txt': 'text/plain; charset=utf-8', '.xml': 'application/xml',
  '.svg': 'image/svg+xml', '.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.webp': 'image/webp',
  '.ico': 'image/x-icon', '.ttf': 'font/ttf', '.woff2': 'font/woff2', '.pdf': 'application/pdf',
};

function send(res, code, type, body) {
  res.writeHead(code, {
    'Content-Type': type,
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'SAMEORIGIN',
    'Referrer-Policy': 'strict-origin-when-cross-origin',
  });
  res.end(body);
}

const server = http.createServer(async (req, res) => {
  try {
    const u = new URL(req.url, 'http://localhost');
    let p = decodeURIComponent(u.pathname);

    // --- API ---
    if (p.startsWith('/api/')) {
      const name = p.slice(5).replace(/\.js$/, '').replace(/\/$/, '');
      if (!ROUTES.includes(name)) return send(res, 404, 'application/json', '{"error":"Неизвестный метод API."}');
      const handler = require(path.join(ROOT, 'api', name + '.js'));
      return handler(req, res);
    }

    // --- статика ---
    if (p === '/') p = '/index.html';
    const file = path.normalize(path.join(ROOT, p));
    if (!file.startsWith(ROOT)) return send(res, 403, 'text/plain', 'Forbidden');
    if (!fs.existsSync(file) || fs.statSync(file).isDirectory()) return send(res, 404, 'text/plain', 'Не найдено');
    const ext = path.extname(file).toLowerCase();
    send(res, 200, MIME[ext] || 'application/octet-stream', fs.readFileSync(file));
  } catch (e) {
    console.error(e);
    send(res, 500, 'text/plain', 'Ошибка сервера');
  }
});

server.listen(PORT, '0.0.0.0', () => console.log(`Тестовый сервер: http://localhost:${PORT} (админка: /admin.html)`));
