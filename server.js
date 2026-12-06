const http = require('http');
const fs = require('fs');
const path = require('path');
const os = require('os');
const crypto = require('crypto');
const express = require('express');
const { WebSocketServer } = require('ws');

// Nạp file .env khi chạy trên máy (trên Render dùng Environment Variables, không cần file này)
(function loadDotEnv() {
  const envPath = path.join(__dirname, '.env');
  if (!fs.existsSync(envPath)) return;
  for (const line of fs.readFileSync(envPath, 'utf8').split(/\r?\n/)) {
    const m = line.match(/^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$/);
    if (m && process.env[m[1]] === undefined) process.env[m[1]] = m[2];
  }
})();

const PORT = Number(process.env.PORT) || 3000;
const API_KEY = process.env.API_KEY || '';
const ADMIN_USER = process.env.ADMIN_USER || 'admin';
const ADMIN_PASS = process.env.ADMIN_PASS || '';
const SESSION_COOKIE = 'sid';
const SESSION_TTL_SEC = 7 * 24 * 60 * 60; // 7 ngày

const DATA_DIR = path.join(__dirname, 'data');
const STATE_FILE = path.join(DATA_DIR, 'state.json');
const MAX_HISTORY = 300;

if (API_KEY.length < 16) {
  console.error('[LOI] Chua cau hinh API_KEY (toi thieu 16 ky tu). Dat bien moi truong API_KEY hoac tao file .env.');
  process.exit(1);
}

if (ADMIN_PASS.length < 6) {
  console.error('[LOI] Chua cau hinh ADMIN_PASS (toi thieu 6 ky tu). Dat bien moi truong ADMIN_PASS hoac tao file .env.');
  process.exit(1);
}

const SESSION_SECRET = crypto
  .createHash('sha256')
  .update((process.env.SESSION_SECRET || API_KEY) + ':vongdeo-session-v1')
  .digest();

function safeEqual(a, b) {
  const hashA = crypto.createHash('sha256').update(String(a)).digest();
  const hashB = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(hashA, hashB);
}

function parseCookies(cookieHeader) {
  const result = {};
  if (!cookieHeader) return result;
  for (const part of String(cookieHeader).split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    try {
      result[key] = decodeURIComponent(val);
    } catch (_err) {
      result[key] = val;
    }
  }
  return result;
}

function createSessionToken(username) {
  const payload = Buffer.from(
    JSON.stringify({
      u: username,
      exp: Date.now() + SESSION_TTL_SEC * 1000
    })
  ).toString('base64url');
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest('base64url');
  return `${payload}.${sig}`;
}

function verifySessionToken(token) {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [payload, sig] = parts;
  const expectedSig = crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest('base64url');
  if (!safeEqual(sig, expectedSig)) return null;

  try {
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    if (!data || typeof data.u !== 'string' || typeof data.exp !== 'number') return null;
    if (Date.now() > data.exp) return null;
    return { user: data.u };
  } catch (_err) {
    return null;
  }
}

function getSessionFromReq(req) {
  const cookies = parseCookies(req.headers.cookie);
  return verifySessionToken(cookies[SESSION_COOKIE]);
}

function hasValidApiKey(req) {
  const raw = req.headers['x-api-key'];
  if (!raw || typeof raw !== 'string') return false;
  return safeEqual(raw, API_KEY);
}

// Chặn truy cập API nếu chưa đăng nhập và không có x-api-key hợp lệ
function requireAuth(req, res, next) {
  if (hasValidApiKey(req) || getSessionFromReq(req)) {
    return next();
  }
  return res.status(401).json({ ok: false, error: 'Chua dang nhap hoac sai API key' });
}

// Giới hạn số lần đăng nhập sai theo IP (10 lần / 15 phút)
const loginAttempts = new Map();
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const MAX_LOGIN_FAILS = 10;

function isRateLimited(ip) {
  const now = Date.now();
  const entry = loginAttempts.get(ip);
  if (!entry || now > entry.resetAt) return false;
  return entry.count >= MAX_LOGIN_FAILS;
}

function recordLoginFailure(ip) {
  const now = Date.now();
  const entry = loginAttempts.get(ip);
  if (!entry || now > entry.resetAt) {
    loginAttempts.set(ip, { count: 1, resetAt: now + LOGIN_WINDOW_MS });
  } else {
    entry.count += 1;
  }
}

function clearLoginFailures(ip) {
  loginAttempts.delete(ip);
}

// Tọa độ mặc định đồng bộ với Node.ino (có thể ghi đè bằng biến môi trường trên Render)
const DEFAULT_STATE = {
  fence: {
    lat: Number(process.env.FENCE_LAT) || 10.883563,
    lng: Number(process.env.FENCE_LNG) || 106.780497,
    radiusM: Number(process.env.FENCE_RADIUS_M) || 10
  },
  nodes: {},
  history: []
};

function loadState() {
  try {
    if (!fs.existsSync(STATE_FILE)) {
      return JSON.parse(JSON.stringify(DEFAULT_STATE));
    }
    const raw = fs.readFileSync(STATE_FILE, 'utf8');
    const parsed = JSON.parse(raw);
    return {
      fence: {
        lat: Number(parsed?.fence?.lat) || DEFAULT_STATE.fence.lat,
        lng: Number(parsed?.fence?.lng) || DEFAULT_STATE.fence.lng,
        radiusM: Number(parsed?.fence?.radiusM) || DEFAULT_STATE.fence.radiusM
      },
      nodes: parsed?.nodes && typeof parsed.nodes === 'object' ? parsed.nodes : {},
      history: Array.isArray(parsed?.history) ? parsed.history.slice(-MAX_HISTORY) : []
    };
  } catch (err) {
    console.error('[WARN] Khong doc duoc state.json, khoi tao trang thai moi:', err.message);
    return JSON.parse(JSON.stringify(DEFAULT_STATE));
  }
}

function saveState(state) {
  try {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    fs.writeFileSync(STATE_FILE, JSON.stringify(state, null, 2), 'utf8');
  } catch (err) {
    console.error('[ERR] Loi luu state.json:', err.message);
  }
}

// Công thức Haversine tính khoảng cách mét giữa 2 tọa độ GPS
function haversineDistance(lat1, lon1, lat2, lon2) {
  const R = 6371000.0;
  const toRad = (deg) => (deg * Math.PI) / 180;
  const dLat = toRad(lat2 - lat1);
  const dLon = toRad(lon2 - lon1);

  const a =
    Math.sin(dLat / 2) * Math.sin(dLat / 2) +
    Math.cos(toRad(lat1)) * Math.cos(toRad(lat2)) * Math.sin(dLon / 2) * Math.sin(dLon / 2);

  const c = 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
  return R * c;
}

function getLocalIPv4List() {
  const ips = [];
  const interfaces = os.networkInterfaces();
  for (const name of Object.keys(interfaces)) {
    for (const iface of interfaces[name] || []) {
      if (iface.family === 'IPv4' && !iface.internal) {
        ips.push({ name, address: iface.address });
      }
    }
  }
  return ips;
}

const state = loadState();
const app = express();
app.set('trust proxy', 1);

const server = http.createServer(app);
const wss = new WebSocketServer({ noServer: true });

app.use(express.json({ limit: '64kb' }));

function broadcast(payload) {
  const message = JSON.stringify(payload);
  for (const client of wss.clients) {
    if (client.readyState === 1) {
      client.send(message);
    }
  }
}

// Chỉ cho phép nâng cấp WebSocket nếu đã đăng nhập hoặc có API key hợp lệ
server.on('upgrade', (req, socket, head) => {
  if (!getSessionFromReq(req) && !hasValidApiKey(req)) {
    socket.write('HTTP/1.1 401 Unauthorized\r\n\r\n');
    socket.destroy();
    return;
  }
  wss.handleUpgrade(req, socket, head, (ws) => {
    wss.emit('connection', ws, req);
  });
});

wss.on('connection', (ws) => {
  ws.send(JSON.stringify({ type: 'init', state }));
});

// ─── TRANG ĐĂNG NHẬP & PHIÊN LÀM VIỆC ────────────────────────
app.get(['/login', '/login.html'], (req, res) => {
  if (getSessionFromReq(req)) {
    return res.redirect('/');
  }
  return res.sendFile(path.join(__dirname, 'public', 'login.html'));
});

app.post('/api/login', (req, res) => {
  const ip = req.ip || req.socket.remoteAddress || 'unknown';
  if (isRateLimited(ip)) {
    return res.status(429).json({ ok: false, error: 'Thử sai quá nhiều lần. Vui lòng chờ 15 phút.' });
  }

  const username = String(req.body?.username || '').trim();
  const password = String(req.body?.password || '');

  if (!safeEqual(username, ADMIN_USER) || !safeEqual(password, ADMIN_PASS)) {
    recordLoginFailure(ip);
    return res.status(401).json({ ok: false, error: 'Sai tài khoản hoặc mật khẩu.' });
  }

  clearLoginFailures(ip);
  const token = createSessionToken(ADMIN_USER);
  const isHttps = req.secure || req.get('x-forwarded-proto') === 'https';
  const cookieFlags = [
    `${SESSION_COOKIE}=${encodeURIComponent(token)}`,
    'HttpOnly',
    'SameSite=Lax',
    'Path=/',
    `Max-Age=${SESSION_TTL_SEC}`
  ];
  if (isHttps) cookieFlags.push('Secure');

  res.setHeader('Set-Cookie', cookieFlags.join('; '));
  return res.json({ ok: true, user: ADMIN_USER });
});

app.post('/api/logout', (req, res) => {
  const isHttps = req.secure || req.get('x-forwarded-proto') === 'https';
  const cookieFlags = [
    `${SESSION_COOKIE}=`,
    'HttpOnly',
    'SameSite=Lax',
    'Path=/',
    'Max-Age=0'
  ];
  if (isHttps) cookieFlags.push('Secure');
  res.setHeader('Set-Cookie', cookieFlags.join('; '));
  return res.json({ ok: true });
});

app.get('/api/me', (req, res) => {
  const session = getSessionFromReq(req);
  if (!session) return res.status(401).json({ ok: false });
  return res.json({ ok: true, user: session.user });
});

// ─── TRANG CHỦ DASHBOARD (BẮT BUỘC ĐĂNG NHẬP) ────────────────
app.get(['/', '/index.html'], (req, res) => {
  if (!getSessionFromReq(req)) {
    return res.redirect('/login');
  }
  return res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// ─── API DỮ LIỆU (CẦN ĐĂNG NHẬP HOẶC X-API-KEY) ─────────────
app.get('/api/state', requireAuth, (_req, res) => {
  res.json(state);
});

function toFiniteOrNull(val) {
  if (val === null || val === undefined || val === '') return null;
  const num = Number(val);
  return Number.isFinite(num) ? num : null;
}

// Endpoint để ESP32 Gateway (dùng x-api-key) hoặc người dùng đã đăng nhập đẩy dữ liệu
app.post('/api/telemetry', requireAuth, (req, res) => {
  const body = req.body || {};
  const nodeId = String(body.nodeId || 'NODE_01').trim().slice(0, 24) || 'NODE_01';
  const rawStatus = String(body.status || 'GPS').trim().toUpperCase();
  const status = ['ALERT', 'SAFE', 'GPS'].includes(rawStatus) ? rawStatus : 'GPS';

  const lat = toFiniteOrNull(body.lat);
  const lng = toFiniteOrNull(body.lng);

  if (lat === null || lng === null || lat < -90 || lat > 90 || lng < -180 || lng > 180) {
    return res.status(400).json({ ok: false, error: 'Toa do lat/lng khong hop le' });
  }

  const hdop = toFiniteOrNull(body.hdop);
  const satellites = toFiniteOrNull(body.satellites);
  const rssi = toFiniteOrNull(body.rssi);
  const snr = toFiniteOrNull(body.snr);
  const uptime = toFiniteOrNull(body.uptime);

  const distanceM = haversineDistance(lat, lng, state.fence.lat, state.fence.lng);
  const isAlert = status === 'ALERT';

  const record = {
    nodeId,
    status,
    isAlert,
    lat: Number(lat.toFixed(6)),
    lng: Number(lng.toFixed(6)),
    distanceM: Number(distanceM.toFixed(1)),
    hdop,
    satellites,
    rssi,
    snr,
    uptime,
    timestamp: new Date().toISOString()
  };

  state.nodes[nodeId] = record;
  state.history.push(record);
  if (state.history.length > MAX_HISTORY) {
    state.history = state.history.slice(-MAX_HISTORY);
  }
  saveState(state);

  const tag = isAlert ? '[ALERT]' : `[${status}]`;
  console.log(`${tag} ${nodeId} | ${record.lat}, ${record.lng} | Cach tam: ${record.distanceM} m | RSSI: ${rssi ?? '--'} dBm`);

  broadcast({
    type: 'telemetry',
    node: record,
    fence: state.fence
  });

  return res.json({ ok: true, node: record });
});

// Cập nhật tâm & bán kính hiển thị vùng an toàn trên Dashboard
app.post('/api/fence', requireAuth, (req, res) => {
  const lat = Number(req.body?.lat);
  const lng = Number(req.body?.lng);
  const radiusM = Number(req.body?.radiusM);

  if (!Number.isFinite(lat) || !Number.isFinite(lng) || !Number.isFinite(radiusM) || radiusM <= 0) {
    return res.status(400).json({ ok: false, error: 'Thong so vung an toan khong hop le' });
  }

  state.fence = {
    lat: Number(lat.toFixed(6)),
    lng: Number(lng.toFixed(6)),
    radiusM: Number(radiusM.toFixed(1))
  };

  for (const id of Object.keys(state.nodes)) {
    const n = state.nodes[id];
    n.distanceM = Number(haversineDistance(n.lat, n.lng, state.fence.lat, state.fence.lng).toFixed(1));
  }

  saveState(state);
  broadcast({ type: 'fence', fence: state.fence, nodes: state.nodes });

  return res.json({ ok: true, fence: state.fence });
});

// Xóa lịch sử di chuyển
app.delete('/api/history', requireAuth, (_req, res) => {
  state.history = [];
  saveState(state);
  broadcast({ type: 'reset_history' });
  return res.json({ ok: true });
});

server.on('error', (err) => {
  if (err.code === 'EADDRINUSE') {
    console.error(`[LOI] Cong ${PORT} dang bi chuong trinh khac su dung.`);
  } else {
    console.error('[LOI SERVER]', err);
  }
  process.exit(1);
});

server.listen(PORT, '0.0.0.0', () => {
  console.log('====================================================');
  console.log(' SERVER GIAM SAT VONG DEO LORA + GPS DANG CHAY');
  console.log('====================================================');
  console.log(` -> Mo tren may tinh : http://localhost:${PORT}`);
  const ips = getLocalIPv4List();
  for (const item of ips) {
    console.log(` -> Mang LAN (${item.name}): http://${item.address}:${PORT}`);
  }
  console.log(` -> API cho ESP32    : POST /api/telemetry (x-api-key)`);
  console.log(` -> Dang nhap web    : tai khoan "${ADMIN_USER}"`);
  console.log('====================================================\n');
});
