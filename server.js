'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

// Load .env if present (zero external dependencies)
const envPath = path.join(__dirname, '.env');
if (fs.existsSync(envPath)) {
  const lines = fs.readFileSync(envPath, 'utf8').split(/\r?\n/);
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eq = trimmed.indexOf('=');
    if (eq === -1) continue;
    const key = trimmed.slice(0, eq).trim();
    let val = trimmed.slice(eq + 1).trim();
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      val = val.slice(1, -1);
    }
    if (!process.env[key]) process.env[key] = val;
  }
}

const HOST = process.env.HOST || '0.0.0.0';
const PORT = Number(process.env.PORT || 3000);
const SESSION_SECRET = process.env.SESSION_SECRET || 'agenvy-commercial-dev-secret-change-in-prod';
const WHATSAPP_VERIFY_TOKEN = process.env.WHATSAPP_VERIFY_TOKEN || 'agenvy_verify_token_2026';

const DATA_DIR = path.join(__dirname, 'data');
const DB_PATH = path.join(DATA_DIR, 'db.json');
const PUBLIC_DIR = path.join(__dirname, 'public');

function ensureDataDir() {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPassword(password, stored) {
  if (!stored || !stored.includes(':')) return false;
  const [salt, keyHex] = stored.split(':');
  const keyBuf = Buffer.from(keyHex, 'hex');
  const derivedBuf = crypto.scryptSync(password, salt, 64);
  if (keyBuf.length !== derivedBuf.length) return false;
  return crypto.timingSafeEqual(keyBuf, derivedBuf);
}

function signToken(payload) {
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const exp = Math.floor(Date.now() / 1000) + 60 * 60 * 24 * 7; // 7 days
  const body = Buffer.from(JSON.stringify({ ...payload, exp })).toString('base64url');
  const sig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(`${header}.${body}`)
    .digest('base64url');
  return `${header}.${body}.${sig}`;
}

function verifyToken(token) {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [header, body, sig] = parts;
  const expectedSig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(`${header}.${body}`)
    .digest('base64url');
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }
  try {
    const data = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
    if (data.exp && data.exp < Math.floor(Date.now() / 1000)) return null;
    return data;
  } catch {
    return null;
  }
}

function createInitialDb() {
  return {
    users: [
      {
        id: 'usr_admin',
        name: 'Aarav Sharma',
        email: 'admin@agenvy.com',
        role: 'Super Admin',
        networkScope: 'All Networks (Commercial)',
        available: true,
        passwordHash: hashPassword('Agenvy@2026'),
        createdAt: new Date().toISOString()
      },
      {
        id: 'usr_pranav',
        name: 'Pranav Kulkarni',
        email: 'pranav@agenvy.com',
        role: 'Sales Manager',
        networkScope: 'All Networks (Commercial)',
        available: true,
        passwordHash: hashPassword('Sales@2026'),
        createdAt: new Date().toISOString()
      },
      {
        id: 'usr_priya',
        name: 'Priya Nair',
        email: 'priya@agenvy.com',
        role: 'Account Executive',
        networkScope: 'All Networks (Commercial)',
        available: true,
        passwordHash: hashPassword('Team@2026'),
        createdAt: new Date().toISOString()
      },
      {
        id: 'usr_ananya',
        name: 'Ananya Iyer',
        email: 'ananya@agenvy.com',
        role: 'Support Lead',
        networkScope: 'All Networks (Commercial)',
        available: true,
        passwordHash: hashPassword('Support@2026'),
        createdAt: new Date().toISOString()
      }
    ],
    crmState: null,
    webhookEvents: []
  };
}

function loadDb() {
  ensureDataDir();
  if (!fs.existsSync(DB_PATH)) {
    const initial = createInitialDb();
    saveDb(initial);
    return initial;
  }
  try {
    return JSON.parse(fs.readFileSync(DB_PATH, 'utf8'));
  } catch {
    const initial = createInitialDb();
    saveDb(initial);
    return initial;
  }
}

function saveDb(db) {
  ensureDataDir();
  const tmpPath = `${DB_PATH}.tmp`;
  fs.writeFileSync(tmpPath, JSON.stringify(db, null, 2), 'utf8');
  fs.renameSync(tmpPath, DB_PATH);
}

function sanitizeUser(u) {
  return {
    id: u.id,
    name: u.name,
    email: u.email,
    role: u.role,
    networkScope: u.networkScope || 'All Networks (Commercial)',
    available: u.available !== false,
    createdAt: u.createdAt
  };
}

function sendJson(res, status, data) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization'
  });
  res.end(body);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > 10 * 1024 * 1024) {
        reject(new Error('Payload too large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      if (!raw) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(new Error('Invalid JSON'));
      }
    });
    req.on('error', reject);
  });
}

function getAuthUser(req, db) {
  const auth = req.headers.authorization || '';
  if (!auth.startsWith('Bearer ')) return null;
  const token = auth.slice(7).trim();
  const claims = verifyToken(token);
  if (!claims) return null;
  const user = db.users.find((u) => u.id === claims.sub);
  return user || null;
}

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.ico': 'image/x-icon'
};

const server = http.createServer(async (req, res) => {
  if (req.method === 'OPTIONS') {
    res.writeHead(204, {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization'
    });
    return res.end();
  }

  const parsedUrl = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const pathname = parsedUrl.pathname;

  try {
    if (pathname === '/health' && req.method === 'GET') {
      return sendJson(res, 200, {
        ok: true,
        company: 'Agenvy PVT. LTD.',
        network: 'All Networks (Commercial)',
        host: HOST,
        port: PORT,
        uptimeSeconds: Math.floor(process.uptime())
      });
    }

    if (pathname === '/api/auth/login' && req.method === 'POST') {
      const body = await readBody(req);
      const email = String(body.email || '').trim().toLowerCase();
      const password = String(body.password || '');
      const db = loadDb();
      const user = db.users.find((u) => u.email.toLowerCase() === email);
      if (!user || !verifyPassword(password, user.passwordHash)) {
        return sendJson(res, 401, { error: 'Invalid email or password.' });
      }
      const token = signToken({ sub: user.id, email: user.email, role: user.role });
      return sendJson(res, 200, { token, user: sanitizeUser(user) });
    }

    if (pathname === '/api/auth/register' && req.method === 'POST') {
      const body = await readBody(req);
      const name = String(body.name || '').trim();
      const email = String(body.email || '').trim().toLowerCase();
      const password = String(body.password || '');
      const role = String(body.role || 'Account Executive').trim();
      if (!name || !email || password.length < 6) {
        return sendJson(res, 400, { error: 'Name, valid email, and password (min 6 chars) are required.' });
      }
      const db = loadDb();
      if (db.users.some((u) => u.email.toLowerCase() === email)) {
        return sendJson(res, 409, { error: 'An account with this email already exists.' });
      }
      const newUser = {
        id: `usr_${crypto.randomBytes(6).toString('hex')}`,
        name,
        email,
        role,
        networkScope: 'All Networks (Commercial)',
        available: true,
        passwordHash: hashPassword(password),
        createdAt: new Date().toISOString()
      };
      db.users.push(newUser);
      saveDb(db);
      const token = signToken({ sub: newUser.id, email: newUser.email, role: newUser.role });
      return sendJson(res, 201, { token, user: sanitizeUser(newUser) });
    }

    if (pathname === '/api/auth/me' && req.method === 'GET') {
      const db = loadDb();
      const user = getAuthUser(req, db);
      if (!user) return sendJson(res, 401, { error: 'Unauthorized' });
      return sendJson(res, 200, { user: sanitizeUser(user) });
    }

    if (pathname === '/api/users' && req.method === 'GET') {
      const db = loadDb();
      const user = getAuthUser(req, db);
      if (!user) return sendJson(res, 401, { error: 'Unauthorized' });
      return sendJson(res, 200, { users: db.users.map(sanitizeUser) });
    }

    if (pathname === '/api/state' && req.method === 'GET') {
      const db = loadDb();
      const user = getAuthUser(req, db);
      if (!user) return sendJson(res, 401, { error: 'Unauthorized' });
      return sendJson(res, 200, { state: db.crmState, webhookEvents: db.webhookEvents.slice(-25) });
    }

    if (pathname === '/api/state' && req.method === 'PUT') {
      const db = loadDb();
      const user = getAuthUser(req, db);
      if (!user) return sendJson(res, 401, { error: 'Unauthorized' });
      const body = await readBody(req);
      db.crmState = body.state || body;
      saveDb(db);
      return sendJson(res, 200, { ok: true, savedAt: new Date().toISOString() });
    }

    if (pathname === '/api/state/reset' && req.method === 'POST') {
      const db = loadDb();
      const user = getAuthUser(req, db);
      if (!user) return sendJson(res, 401, { error: 'Unauthorized' });
      db.crmState = null;
      saveDb(db);
      return sendJson(res, 200, { ok: true });
    }

    // Meta WhatsApp Cloud API Webhook Verification
    if (pathname === '/api/webhooks/whatsapp' && req.method === 'GET') {
      const mode = parsedUrl.searchParams.get('hub.mode');
      const token = parsedUrl.searchParams.get('hub.verify_token');
      const challenge = parsedUrl.searchParams.get('hub.challenge');
      if (mode === 'subscribe' && token === WHATSAPP_VERIFY_TOKEN) {
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        return res.end(challenge || '');
      }
      return sendJson(res, 403, { error: 'Webhook verification failed' });
    }

    // Meta WhatsApp Cloud API Webhook Receiver
    if (pathname === '/api/webhooks/whatsapp' && req.method === 'POST') {
      const body = await readBody(req);
      const db = loadDb();
      db.webhookEvents.push({
        id: `wh_${Date.now()}`,
        receivedAt: new Date().toISOString(),
        payload: body
      });
      if (db.webhookEvents.length > 100) {
        db.webhookEvents = db.webhookEvents.slice(-100);
      }
      saveDb(db);
      return sendJson(res, 200, { received: true });
    }

    // Static frontend serving
    let relPath = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
    const resolved = path.resolve(PUBLIC_DIR, relPath);
    if (!resolved.startsWith(PUBLIC_DIR)) {
      return sendJson(res, 403, { error: 'Forbidden' });
    }
    if (fs.existsSync(resolved) && fs.statSync(resolved).isFile()) {
      const ext = path.extname(resolved).toLowerCase();
      res.writeHead(200, { 'Content-Type': MIME_TYPES[ext] || 'application/octet-stream' });
      return fs.createReadStream(resolved).pipe(res);
    }

    // SPA fallback to index.html
    const indexFile = path.join(PUBLIC_DIR, 'index.html');
    if (fs.existsSync(indexFile)) {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      return fs.createReadStream(indexFile).pipe(res);
    }

    return sendJson(res, 404, { error: 'Not found' });
  } catch (err) {
    return sendJson(res, 500, { error: err.message || 'Internal Server Error' });
  }
});

server.listen(PORT, HOST, () => {
  console.log(`Agenvy PVT. LTD. WhatsApp CRM listening on http://${HOST}:${PORT} (All Networks · Commercial)`);
});
