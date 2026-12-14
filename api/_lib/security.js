/* ============================================================
   ДЕЛАЕМ ФАРЫ — ядро безопасности админ-панели.
   Пароли: Argon2id. TOTP: RFC 6238 (Google Authenticator).
   Сессии: непрозрачные токены, хранятся ТОЛЬКО на сервере (в БД),
   в cookie — HttpOnly/Secure/SameSite=Strict.
   ============================================================ */
'use strict';

const crypto = require('crypto');
const { argon2id } = require('hash-wasm');
const { authenticator } = require('otplib');
const db = require('./db');

authenticator.options = { window: 1, step: 30 };

const SESSION_COOKIE = 'df_session';
const SESSION_TTL_MS = 12 * 60 * 60 * 1000;      // абсолютный срок — 12 часов
const IDLE_MS = 60 * 60 * 1000;                  // выход при бездействии — 60 минут
const ELEVATED_MS = 10 * 60 * 1000;              // «повышенный» доступ после повторной проверки — 10 минут
const PREAUTH_MS = 5 * 60 * 1000;                // второй шаг входа — 5 минут
const FAILS_PER_LOGIN = 5, FAILS_LOGIN_WINDOW_MIN = 15, LOCK_LOGIN_MIN = 15;
const FAILS_PER_IP = 20, FAILS_IP_WINDOW_MIN = 60, LOCK_IP_MIN = 60;

/* ---------------- секрет приложения (шифрование TOTP-секретов) ---------------- */
let appSecret = null;
function getAppSecret() {
  if (appSecret) return appSecret;
  if (process.env.APP_SECRET && process.env.APP_SECRET.length >= 16) {
    appSecret = Buffer.from(process.env.APP_SECRET, 'utf8');
    return appSecret;
  }
  if (db.IS_PROD) throw new Error('APP_SECRET не задан: в продакшене обязателен (32+ символов).');
  // dev: генерируем один раз и сохраняем локально
  const fs = require('fs');
  const p = require('path').join(process.cwd(), '.data', 'secret');
  try { appSecret = Buffer.from(fs.readFileSync(p, 'utf8'), 'utf8'); }
  catch (e) {
    appSecret = crypto.randomBytes(32);
    fs.mkdirSync(require('path').dirname(p), { recursive: true });
    fs.writeFileSync(p, appSecret.toString('hex'));
  }
  return appSecret;
}

function encryptSecret(plain) {
  const key = crypto.createHash('sha256').update(getAppSecret()).digest();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ct = Buffer.concat([cipher.update(plain, 'utf8'), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), ct]).toString('base64');
}

function decryptSecret(blob) {
  const key = crypto.createHash('sha256').update(getAppSecret()).digest();
  const raw = Buffer.from(blob, 'base64');
  const iv = raw.slice(0, 12), tag = raw.slice(12, 28), ct = raw.slice(28);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ct), decipher.final()]).toString('utf8');
}

/* ---------------- пароли: Argon2id ---------------- */
const ARGON = { parallelism: 1, iterations: 3, memorySize: 65536, hashLength: 32 };

async function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const hash = await argon2id({ password, salt, ...ARGON, outputType: 'hex' });
  return `argon2id$v=19$m=${ARGON.memorySize},t=${ARGON.iterations},p=${ARGON.parallelism}$${salt.toString('hex')}$${hash}`;
}

async function verifyPassword(password, stored) {
  try {
    const parts = stored.split('$');
    if (parts.length !== 5 || parts[0] !== 'argon2id') return false;
    const m = parts[2].match(/m=(\d+),t=(\d+),p=(\d+)/);
    if (!m) return false;
    const salt = Buffer.from(parts[3], 'hex');
    const expected = parts[4];
    const got = await argon2id({
      password, salt,
      memorySize: parseInt(m[1], 10), iterations: parseInt(m[2], 10), parallelism: parseInt(m[3], 10),
      hashLength: expected.length / 2, outputType: 'hex',
    });
    return crypto.timingSafeEqual(Buffer.from(got, 'hex'), Buffer.from(expected, 'hex'));
  } catch (e) { return false; }
}

const COMMON_PASSWORDS = ['password', '12345678', '123456789', 'qwerty123', 'admin123', 'password1', 'delo12345', 'fary2024', 'fary2026'];

function checkPasswordStrength(pw, login) {
  if (typeof pw !== 'string' || pw.length < 10) return 'Пароль должен быть не короче 10 символов.';
  if (pw.length > 200) return 'Пароль слишком длинный.';
  const lower = pw.toLowerCase();
  if (COMMON_PASSWORDS.includes(lower)) return 'Этот пароль слишком популярный — придумайте другой.';
  if (login && lower.includes(String(login).toLowerCase())) return 'Пароль не должен содержать логин.';
  const classes = [/[a-zа-я]/, /[A-ZА-Я]/, /\d/, /[^\wа-яё]/].filter(re => re.test(pw)).length;
  if (classes < 3) return 'В пароле нужны буквы разного регистра, цифры и хотя бы один спецсимвол.';
  return null;
}

/* ---------------- токены, хеши ---------------- */
const sha256hex = (s) => crypto.createHash('sha256').update(s).digest('hex');
const randomToken = (bytes = 32) => crypto.randomBytes(bytes).toString('hex');
const uuid = () => crypto.randomUUID();

function safeEqual(a, b) {
  const ba = Buffer.from(String(a)), bb = Buffer.from(String(b));
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

/* ---------------- TOTP + резервные коды ---------------- */
function totpSecret() { return authenticator.generateSecret(20); }
function totpUri(login, secret) { return authenticator.keyuri(`Делаем фары:${login}`, 'Делаем фары', secret); }
function totpVerify(token, secret) {
  try { return authenticator.verify({ token: String(token || '').trim(), secret }); }
  catch (e) { return false; }
}

function generateBackupCodes() {
  const codes = [];
  for (let i = 0; i < 10; i++) codes.push(randomToken(4).toUpperCase().replace(/(.{4})(.{4})/, '$1-$2'));
  return codes;
}
const backupCodeHash = (code) => sha256hex(String(code).trim().toUpperCase());

/* ---------------- cookie / сессии ---------------- */
function parseCookies(req) {
  const out = {};
  (req.headers.cookie || '').split(';').forEach(p => {
    const i = p.indexOf('=');
    if (i > 0) out[p.slice(0, i).trim()] = decodeURIComponent(p.slice(i + 1).trim());
  });
  return out;
}

function setSessionCookie(res, token) {
  const secure = db.IS_PROD ? '; Secure' : '';
  res.setHeader('Set-Cookie', `${SESSION_COOKIE}=${token}; Path=/; Max-Age=${SESSION_TTL_MS / 1000}; HttpOnly${secure}; SameSite=Strict`);
}

function clearSessionCookie(res) {
  const secure = db.IS_PROD ? '; Secure' : '';
  res.setHeader('Set-Cookie', `${SESSION_COOKIE}=; Path=/; Max-Age=0; HttpOnly${secure}; SameSite=Strict`);
}

/**
 * Проверяет сессионный cookie. Возвращает { session, user } или null.
 * Проверки: существование, отзыв, idle-таймаут, абсолютный срок, блокировка юзера.
 */
async function verifySession(req) {
  const token = parseCookies(req)[SESSION_COOKIE];
  if (!token) return null;
  const id = sha256hex(token);
  const s = await db.getSession(id);
  if (!s || s.revoked_at) return null;
  const now = Date.now();
  const created = new Date(s.created_at).getTime();
  const seen = new Date(s.last_seen_at).getTime();
  if (now - created > SESSION_TTL_MS || now - seen > IDLE_MS) {
    await db.revokeSession(id);
    return null;
  }
  const user = await db.findUserById(s.user_id);
  if (!user || user.blocked) return null;
  await db.touchSession(id);
  return { session: { ...s, id }, user };
}

function isElevated(session) {
  return !!(session.elevated_until && new Date(session.elevated_until).getTime() > Date.now());
}

async function createSessionFor(userId, ip, ua) {
  const token = randomToken(32);
  const id = sha256hex(token);
  await db.createSession({ id, user_id: userId, ip, ua });
  return token;
}

/* ---------------- CSRF: токен, производный от сессии ---------------- */
function csrfTokenFor(sessionId) {
  return crypto.createHmac('sha256', getAppSecret()).update('csrf:' + sessionId).digest('hex');
}
function csrfOk(sessionId, headerToken) {
  return !!headerToken && safeEqual(csrfTokenFor(sessionId), headerToken);
}

/* ---------------- лимиты попыток входа ---------------- */
async function loginRateStatus(login, ip) {
  const now = Date.now();
  const winLogin = new Date(now - FAILS_LOGIN_WINDOW_MIN * 60000).toISOString();
  const winIp = new Date(now - FAILS_IP_WINDOW_MIN * 60000).toISOString();
  const byLogin = await db.countFails({ login }, winLogin);
  const byIp = await db.countFails({ ip }, winIp);
  if (byLogin >= FAILS_PER_LOGIN) return { locked: true, retryAfterSec: LOCK_LOGIN_MIN * 60, reason: 'Слишком много неудачных попыток для этого логина. Вход временно закрыт.' };
  if (byIp >= FAILS_PER_IP) return { locked: true, retryAfterSec: LOCK_IP_MIN * 60, reason: 'Слишком много неудачных попыток с вашего адреса. Вход временно закрыт.' };
  return { locked: false };
}

/* ---------------- роли и права на поля конфига ---------------- */
const CONFIG_GROUPS = {
  editor: ['about', 'reviews', 'portfolio'],
  admin: ['about', 'reviews', 'portfolio', 'phones', 'address', 'schedule', 'map', 'socials', 'max', 'prices'],
  owner: ['about', 'reviews', 'portfolio', 'phones', 'address', 'schedule', 'map', 'socials', 'max', 'prices'],
};

function filterConfigForRole(role, incoming, current) {
  const allowed = CONFIG_GROUPS[role] || [];
  const out = { ...(current || {}) };
  for (const key of allowed) {
    if (incoming[key] !== undefined) out[key] = incoming[key];
  }
  out.updated = new Date().toISOString().slice(0, 10);
  return out;
}

const hasRole = (user, ...roles) => !!user && roles.includes(user.role);

module.exports = {
  SESSION_COOKIE, SESSION_TTL_MS, IDLE_MS, ELEVATED_MS, PREAUTH_MS,
  hashPassword, verifyPassword, checkPasswordStrength,
  sha256hex, randomToken, uuid, safeEqual,
  encryptSecret, decryptSecret,
  totpSecret, totpUri, totpVerify,
  generateBackupCodes, backupCodeHash,
  parseCookies, setSessionCookie, clearSessionCookie,
  verifySession, createSessionFor, isElevated,
  csrfTokenFor, csrfOk,
  loginRateStatus,
  CONFIG_GROUPS, filterConfigForRole, hasRole,
};
