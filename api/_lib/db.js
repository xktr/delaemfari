/* ============================================================
   ДЕЛАЕМ ФАРЫ — слой данных для админ-панели.
   Два драйвера:
     - postgres (по DATABASE_URL) — обязательно в продакшене;
     - jsonfile (.data/db.json) — только для локальной разработки.
   Никаких секретов в коде: все ключи — из переменных окружения.
   ============================================================ */
'use strict';

const fs = require('fs');
const path = require('path');

const IS_PROD = process.env.NODE_ENV === 'production' || !!process.env.VERCEL;
const DATABASE_URL = process.env.DATABASE_URL || '';

if (IS_PROD && !DATABASE_URL) {
  // Fail closed: без БД админка не работает вовсе, а не «вроде защищена».
  throw new Error('DATABASE_URL не задан: в продакшене требуется PostgreSQL (см. README, раздел «Безопасность»).');
}

/* ------------------------- PostgreSQL ------------------------- */
let pool = null;
let pgReady = null;

function pg() {
  if (!pool) {
    const { Pool } = require('pg');
    pool = new Pool({
      connectionString: DATABASE_URL,
      ssl: DATABASE_URL.includes('localhost') ? false : { rejectUnauthorized: false },
      max: 5,
    });
  }
  return pool;
}

async function pgInit() {
  if (!pgReady) {
    pgReady = pg().query(`
      CREATE TABLE IF NOT EXISTS users (
        id            TEXT PRIMARY KEY,
        login         TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        role          TEXT NOT NULL CHECK (role IN ('owner','admin','editor')),
        blocked       BOOLEAN NOT NULL DEFAULT FALSE,
        totp_secret   TEXT,
        totp_enabled  BOOLEAN NOT NULL DEFAULT FALSE,
        created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
        updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
        last_login_at TIMESTAMPTZ
      );
      CREATE TABLE IF NOT EXISTS backup_codes (
        id         TEXT PRIMARY KEY,
        user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        code_hash  TEXT NOT NULL,
        used_at    TIMESTAMPTZ
      );
      CREATE TABLE IF NOT EXISTS preauth (
        id         TEXT PRIMARY KEY,
        user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        created_at TIMESTAMPTZ NOT NULL DEFAULT now()
      );
      CREATE TABLE IF NOT EXISTS sessions (
        id             TEXT PRIMARY KEY,
        user_id        TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        ip             TEXT,
        ua             TEXT,
        created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
        last_seen_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
        elevated_until TIMESTAMPTZ,
        revoked_at     TIMESTAMPTZ
      );
      CREATE TABLE IF NOT EXISTS login_attempts (
        id         BIGSERIAL PRIMARY KEY,
        login      TEXT,
        ip         TEXT,
        ua         TEXT,
        success    BOOLEAN NOT NULL,
        reason     TEXT,
        created_at TIMESTAMPTZ NOT NULL DEFAULT now()
      );
      CREATE TABLE IF NOT EXISTS audit_log (
        id         BIGSERIAL PRIMARY KEY,
        user_id    TEXT,
        action     TEXT NOT NULL,
        details    JSONB NOT NULL DEFAULT '{}'::jsonb,
        ip         TEXT,
        created_at TIMESTAMPTZ NOT NULL DEFAULT now()
      );
      CREATE TABLE IF NOT EXISTS config_store (
        id         INTEGER PRIMARY KEY DEFAULT 1,
        data       JSONB NOT NULL,
        updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
        updated_by TEXT
      );
      CREATE TABLE IF NOT EXISTS app_meta (
        key   TEXT PRIMARY KEY,
        value TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
      CREATE INDEX IF NOT EXISTS idx_attempts_time ON login_attempts(created_at);
      CREATE INDEX IF NOT EXISTS idx_audit_time ON audit_log(created_at);
    `);
  }
  return pgReady;
}

/* ------------------------- JSON-файл (dev) ------------------------- */
const DATA_DIR = path.join(process.cwd(), '.data');
const DATA_FILE = path.join(DATA_DIR, 'db.json');

function loadJson() {
  try {
    return JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
  } catch (e) {
    return { users: [], backup_codes: [], preauth: [], sessions: [], login_attempts: [], audit_log: [], config_store: null, app_meta: {} };
  }
}

function saveJson(db) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  const tmp = DATA_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(db, null, 1), 'utf8');
  fs.renameSync(tmp, DATA_FILE);
}

const usePg = !!DATABASE_URL;

/* ============================ API ============================ */

// ---------- users ----------
async function countUsers() {
  if (usePg) { await pgInit(); const r = await pg().query('SELECT COUNT(*)::int AS n FROM users'); return r.rows[0].n; }
  return loadJson().users.length;
}

async function findUserByLogin(login) {
  if (usePg) { await pgInit(); const r = await pg().query('SELECT * FROM users WHERE login = $1', [login]); return r.rows[0] || null; }
  return loadJson().users.find(u => u.login === login) || null;
}

async function findUserById(id) {
  if (usePg) { await pgInit(); const r = await pg().query('SELECT * FROM users WHERE id = $1', [id]); return r.rows[0] || null; }
  return loadJson().users.find(u => u.id === id) || null;
}

async function listUsers() {
  if (usePg) { await pgInit(); const r = await pg().query('SELECT id, login, role, blocked, totp_enabled, created_at, updated_at, last_login_at FROM users ORDER BY created_at'); return r.rows; }
  return loadJson().users.map(u => ({ id: u.id, login: u.login, role: u.role, blocked: u.blocked, totp_enabled: u.totp_enabled, created_at: u.created_at, updated_at: u.updated_at, last_login_at: u.last_login_at }));
}

async function createUser(u) {
  if (usePg) {
    await pgInit();
    await pg().query(
      'INSERT INTO users (id, login, password_hash, role, totp_secret, totp_enabled) VALUES ($1,$2,$3,$4,$5,$6)',
      [u.id, u.login, u.password_hash, u.role, u.totp_secret || null, !!u.totp_enabled]);
    return;
  }
  const db = loadJson();
  db.users.push({ ...u, blocked: false, created_at: new Date().toISOString(), updated_at: new Date().toISOString(), last_login_at: null });
  saveJson(db);
}

async function updateUser(id, fields) {
  const allowed = ['password_hash', 'role', 'blocked', 'totp_secret', 'totp_enabled', 'last_login_at', 'login'];
  const keys = Object.keys(fields).filter(k => allowed.includes(k));
  if (usePg) {
    await pgInit();
    const sets = keys.map((k, i) => `${k} = $${i + 2}`).join(', ');
    await pg().query(`UPDATE users SET ${sets}, updated_at = now() WHERE id = $1`, [id, ...keys.map(k => fields[k])]);
    return;
  }
  const db = loadJson();
  const u = db.users.find(x => x.id === id);
  if (u) { keys.forEach(k => { u[k] = fields[k]; }); u.updated_at = new Date().toISOString(); saveJson(db); }
}

async function deleteUser(id) {
  if (usePg) { await pgInit(); await pg().query('DELETE FROM users WHERE id = $1', [id]); return; }
  const db = loadJson();
  db.users = db.users.filter(u => u.id !== id);
  db.backup_codes = db.backup_codes.filter(c => c.user_id !== id);
  db.sessions = db.sessions.filter(s => s.user_id !== id);
  saveJson(db);
}

// ---------- backup codes ----------
async function replaceBackupCodes(userId, hashes) {
  if (usePg) {
    await pgInit();
    await pg().query('DELETE FROM backup_codes WHERE user_id = $1', [userId]);
    for (const h of hashes) await pg().query('INSERT INTO backup_codes (id, user_id, code_hash) VALUES ($1,$2,$3)', [Math.random().toString(36).slice(2) + Date.now(), userId, h]);
    return;
  }
  const db = loadJson();
  db.backup_codes = db.backup_codes.filter(c => c.user_id !== userId);
  hashes.forEach(h => db.backup_codes.push({ id: Math.random().toString(36).slice(2), user_id: userId, code_hash: h, used_at: null }));
  saveJson(db);
}

async function consumeBackupCode(userId, codeHash) {
  if (usePg) {
    await pgInit();
    const r = await pg().query('UPDATE backup_codes SET used_at = now() WHERE user_id = $1 AND code_hash = $2 AND used_at IS NULL RETURNING id', [userId, codeHash]);
    return r.rowCount > 0;
  }
  const db = loadJson();
  const c = db.backup_codes.find(x => x.user_id === userId && x.code_hash === codeHash && !x.used_at);
  if (!c) return false;
  c.used_at = new Date().toISOString();
  saveJson(db);
  return true;
}

// ---------- preauth (второй шаг входа) ----------
async function createPreauth(id, userId) {
  if (usePg) { await pgInit(); await pg().query('INSERT INTO preauth (id, user_id) VALUES ($1,$2)', [id, userId]); return; }
  const db = loadJson();
  db.preauth.push({ id, user_id: userId, created_at: new Date().toISOString() });
  saveJson(db);
}

async function getPreauth(id) {
  if (usePg) { await pgInit(); const r = await pg().query('SELECT * FROM preauth WHERE id = $1', [id]); return r.rows[0] || null; }
  return loadJson().preauth.find(p => p.id === id) || null;
}

async function deletePreauth(id) {
  if (usePg) { await pgInit(); await pg().query('DELETE FROM preauth WHERE id = $1', [id]); return; }
  const db = loadJson();
  db.preauth = db.preauth.filter(p => p.id !== id);
  saveJson(db);
}

// ---------- sessions ----------
async function createSession(s) {
  if (usePg) {
    await pgInit();
    await pg().query('INSERT INTO sessions (id, user_id, ip, ua) VALUES ($1,$2,$3,$4)', [s.id, s.user_id, s.ip || '', (s.ua || '').slice(0, 300)]);
    return;
  }
  const db = loadJson();
  db.sessions.push({ id: s.id, user_id: s.user_id, ip: s.ip || '', ua: (s.ua || '').slice(0, 300), created_at: new Date().toISOString(), last_seen_at: new Date().toISOString(), elevated_until: null, revoked_at: null });
  saveJson(db);
}

async function getSession(id) {
  if (usePg) { await pgInit(); const r = await pg().query('SELECT * FROM sessions WHERE id = $1', [id]); return r.rows[0] || null; }
  return loadJson().sessions.find(x => x.id === id) || null;
}

async function touchSession(id) {
  if (usePg) { await pgInit(); await pg().query('UPDATE sessions SET last_seen_at = now() WHERE id = $1', [id]); return; }
  const db = loadJson();
  const s = db.sessions.find(x => x.id === id);
  if (s) { s.last_seen_at = new Date().toISOString(); saveJson(db); }
}

async function setElevated(id, untilIso) {
  if (usePg) { await pgInit(); await pg().query('UPDATE sessions SET elevated_until = $2 WHERE id = $1', [id, untilIso]); return; }
  const db = loadJson();
  const s = db.sessions.find(x => x.id === id);
  if (s) { s.elevated_until = untilIso; saveJson(db); }
}

async function revokeSession(id) {
  if (usePg) { await pgInit(); await pg().query('UPDATE sessions SET revoked_at = now() WHERE id = $1', [id]); return; }
  const db = loadJson();
  const s = db.sessions.find(x => x.id === id);
  if (s) { s.revoked_at = new Date().toISOString(); saveJson(db); }
}

async function revokeUserSessions(userId, exceptId) {
  if (usePg) {
    await pgInit();
    await pg().query('UPDATE sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL AND id <> $2', [userId, exceptId || '']);
    return;
  }
  const db = loadJson();
  db.sessions.forEach(s => {
    if (s.user_id === userId && s.id !== exceptId && !s.revoked_at) s.revoked_at = new Date().toISOString();
  });
  saveJson(db);
}

async function listSessions(userId) {
  if (usePg) {
    await pgInit();
    const r = userId
      ? await pg().query('SELECT id, user_id, ip, ua, created_at, last_seen_at, elevated_until, revoked_at FROM sessions WHERE user_id = $1 ORDER BY created_at DESC LIMIT 100', [userId])
      : await pg().query('SELECT id, user_id, ip, ua, created_at, last_seen_at, elevated_until, revoked_at FROM sessions ORDER BY created_at DESC LIMIT 200');
    return r.rows;
  }
  const all = loadJson().sessions;
  const rows = userId ? all.filter(s => s.user_id === userId) : all;
  return rows.slice(-200).reverse();
}

// ---------- login attempts ----------
async function addAttempt(a) {
  if (usePg) {
    await pgInit();
    await pg().query('INSERT INTO login_attempts (login, ip, ua, success, reason) VALUES ($1,$2,$3,$4,$5)', [a.login || '', a.ip || '', (a.ua || '').slice(0, 300), !!a.success, a.reason || '']);
    return;
  }
  const db = loadJson();
  db.login_attempts.push({ id: db.login_attempts.length + 1, login: a.login || '', ip: a.ip || '', ua: (a.ua || '').slice(0, 300), success: !!a.success, reason: a.reason || '', created_at: new Date().toISOString() });
  saveJson(db);
}

async function countFails(where, sinceIso) {
  if (usePg) {
    await pgInit();
    const r = where.login !== undefined
      ? await pg().query('SELECT COUNT(*)::int AS n FROM login_attempts WHERE success = FALSE AND login = $1 AND created_at > $2', [where.login, sinceIso])
      : await pg().query('SELECT COUNT(*)::int AS n FROM login_attempts WHERE success = FALSE AND ip = $1 AND created_at > $2', [where.ip, sinceIso]);
    return r.rows[0].n;
  }
  const rows = loadJson().login_attempts.filter(x => !x.success && new Date(x.created_at) > new Date(sinceIso));
  return where.login !== undefined ? rows.filter(x => x.login === where.login).length : rows.filter(x => x.ip === where.ip).length;
}

async function listAttempts(limit) {
  if (usePg) { await pgInit(); const r = await pg().query('SELECT * FROM login_attempts ORDER BY created_at DESC LIMIT $1', [limit || 100]); return r.rows; }
  return loadJson().login_attempts.slice(-(limit || 100)).reverse();
}

// ---------- audit ----------
async function addAudit(a) {
  if (usePg) {
    await pgInit();
    await pg().query('INSERT INTO audit_log (user_id, action, details, ip) VALUES ($1,$2,$3,$4)', [a.user_id || null, a.action, JSON.stringify(a.details || {}), a.ip || '']);
    return;
  }
  const db = loadJson();
  db.audit_log.push({ id: db.audit_log.length + 1, user_id: a.user_id || null, action: a.action, details: a.details || {}, ip: a.ip || '', created_at: new Date().toISOString() });
  saveJson(db);
}

async function listAudit(limit) {
  if (usePg) { await pgInit(); const r = await pg().query('SELECT * FROM audit_log ORDER BY created_at DESC LIMIT $1', [limit || 200]); return r.rows; }
  return loadJson().audit_log.slice(-(limit || 200)).reverse();
}

// ---------- config ----------
async function getConfig() {
  if (usePg) { await pgInit(); const r = await pg().query('SELECT data FROM config_store WHERE id = 1'); return r.rows[0] ? r.rows[0].data : null; }
  return loadJson().config_store;
}

async function saveConfig(data, updatedBy) {
  if (usePg) {
    await pgInit();
    await pg().query(
      `INSERT INTO config_store (id, data, updated_at, updated_by) VALUES (1, $1, now(), $2)
       ON CONFLICT (id) DO UPDATE SET data = $1, updated_at = now(), updated_by = $2`,
      [JSON.stringify(data), updatedBy || null]);
    return;
  }
  const db = loadJson();
  db.config_store = data;
  saveJson(db);
}

// ---------- meta ----------
async function getMeta(key) {
  if (usePg) { await pgInit(); const r = await pg().query('SELECT value FROM app_meta WHERE key = $1', [key]); return r.rows[0] ? r.rows[0].value : null; }
  return loadJson().app_meta[key] || null;
}

async function setMeta(key, value) {
  if (usePg) {
    await pgInit();
    await pg().query('INSERT INTO app_meta (key, value) VALUES ($1,$2) ON CONFLICT (key) DO UPDATE SET value = $2', [key, value]);
    return;
  }
  const db = loadJson();
  db.app_meta[key] = value;
  saveJson(db);
}

module.exports = {
  IS_PROD, usePg,
  countUsers, findUserByLogin, findUserById, listUsers, createUser, updateUser, deleteUser,
  replaceBackupCodes, consumeBackupCode,
  createPreauth, getPreauth, deletePreauth,
  createSession, getSession, touchSession, setElevated, revokeSession, revokeUserSessions, listSessions,
  addAttempt, countFails, listAttempts,
  addAudit, listAudit,
  getConfig, saveConfig,
  getMeta, setMeta,
};
