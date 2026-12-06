const http = require('http');
const fs = require('fs');
const path = require('path');
const os = require('os');
const crypto = require('crypto');
const express = require('express');
const { WebSocketServer } = require('ws');
const { createDatabase, verifyPassword, normalizeUsername, normalizeNodeId } = require('./db');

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
const ADMIN_USER = normalizeUsername(process.env.ADMIN_USER || 'admin');
const ADMIN_PASS = process.env.ADMIN_PASS || '';
const SESSION_COOKIE = 'sid';
const SESSION_TTL_SEC = 7 * 24 * 60 * 60; // 7 ngày

if (API_KEY.length < 16) {
  console.error('[LOI] Chua cau hinh API_KEY (toi thieu 16 ky tu). Dat bien moi truong API_KEY hoac tao file .env.');
  process.exit(1);
}

if (ADMIN_PASS.length < 6) {
  console.error('[LOI] Chua cau hinh ADMIN_PASS (toi thieu 6 ky tu). Dat bien moi truong ADMIN_PASS hoac tao file .env.');
  process.exit(1);
}

const DEFAULT_FENCE = {
  lat: Number(process.env.FENCE_LAT) || 10.883563,
  lng: Number(process.env.FENCE_LNG) || 106.780497,
  radiusM: Number(process.env.FENCE_RADIUS_M) || 10
};
const DEFAULT_CLAIM_PIN = String(process.env.DEFAULT_CLAIM_PIN || '123456').trim();

const SESSION_SECRET = crypto
  .createHash('sha256')
  .update((process.env.SESSION_SECRET || API_KEY) + ':vongdeo-session-v2')
  .digest();

const db = createDatabase(DEFAULT_FENCE, DEFAULT_CLAIM_PIN);
let dbMode = 'local';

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

function createSessionToken(user) {
  const payload = Buffer.from(
    JSON.stringify({
      u: user.username,
      r: user.role,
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
    return { username: data.u, role: data.r || 'customer' };
  } catch (_err) {
    return null;
  }
}

async function getAuthenticatedUser(req) {
  const cookies = parseCookies(req.headers.cookie);
  const tokenData = verifySessionToken(cookies[SESSION_COOKIE]);
  if (!tokenData) return null;
  const user = await db.getUserByUsername(tokenData.username);
  if (!user) return null;
  return {
    username: user.username,
    fullName: user.fullName,
    role: user.role
  };
}

function hasValidApiKey(req) {
  const raw = req.headers['x-api-key'];
  if (!raw || typeof raw !== 'string') return false;
  return safeEqual(raw, API_KEY);
}

function canAccessDevice(user, device) {
  if (!user || !device) return false;
  if (user.role === 'admin') return true;
  return Boolean(device.ownerUsername && device.ownerUsername === user.username);
}

// Bọc route async để Express 4 bắt được lỗi tự động
const wrap = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

const requireUser = wrap(async (req, res, next) => {
  const user = await getAuthenticatedUser(req);
  if (!user) {
    return res.status(401).json({ ok: false, error: 'Chua dang nhap' });
  }
  req.user = user;
  next();
});

function requireAdmin(req, res, next) {
  if (!req.user || req.user.role !== 'admin') {
    return res.status(403).json({ ok: false, error: 'Chi quan tri vien moi duoc thuc hien' });
  }
  next();
}

const requireGatewayOrUser = wrap(async (req, res, next) => {
  if (hasValidApiKey(req)) {
    req.isGateway = true;
    return next();
  }
  const user = await getAuthenticatedUser(req);
  if (!user) {
    return res.status(401).json({ ok: false, error: 'Chua dang nhap hoac sai API key' });
  }
  req.user = user;
  next();
});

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

function toFiniteOrNull(val) {
  if (val === null || val === undefined || val === '') return null;
  const num = Number(val);
  return Number.isFinite(num) ? num : null;
}

const app = express();
app.set('trust proxy', 1);

const server = http.createServer(app);
const wss = new WebSocketServer({ noServer: true });

app.use(express.json({ limit: '64kb' }));

// Chỉ gửi sự kiện WebSocket tới Admin hoặc đúng khách hàng sở hữu thiết bị đó
function broadcastToDevice(device, payload) {
  const message = JSON.stringify(payload);
  for (const client of wss.clients) {
    if (client.readyState !== 1 || !client.user) continue;
    if (canAccessDevice(client.user, device)) {
      client.send(message);
    }
  }
}

server.on('upgrade', (req, socket, head) => {
  getAuthenticatedUser(req)
    .then((user) => {
      if (!user) {
        socket.write('HTTP/1.1 401 Unauthorized\r\n\r\n');
        socket.destroy();
        return;
      }
      wss.handleUpgrade(req, socket, head, (ws) => {
        ws.user = user;
        wss.emit('connection', ws, req);
      });
    })
    .catch(() => {
      socket.write('HTTP/1.1 500 Internal Server Error\r\n\r\n');
      socket.destroy();
    });
});

wss.on('connection', async (ws) => {
  try {
    const devices = await db.listDevicesForUser(ws.user);
    const selectedNodeId = devices.length > 0 ? devices[0].nodeId : null;
    const history = selectedNodeId ? await db.getHistory(selectedNodeId) : [];
    ws.send(
      JSON.stringify({
        type: 'init',
        user: ws.user,
        dbMode,
        devices,
        selectedNodeId,
        history
      })
    );
  } catch (err) {
    console.error('[WS INIT ERR]', err.message);
  }
});

// ─── ĐĂNG NHẬP / ĐĂNG KÝ / ĐĂNG XUẤT ─────────────────────────
function setSessionCookie(req, res, user) {
  const token = createSessionToken(user);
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
}

app.get(
  ['/login', '/login.html'],
  wrap(async (req, res) => {
    if (await getAuthenticatedUser(req)) {
      return res.redirect('/');
    }
    return res.sendFile(path.join(__dirname, 'public', 'login.html'));
  })
);

app.get(
  ['/register', '/register.html'],
  wrap(async (req, res) => {
    if (await getAuthenticatedUser(req)) {
      return res.redirect('/');
    }
    return res.sendFile(path.join(__dirname, 'public', 'register.html'));
  })
);

app.post(
  '/api/register',
  wrap(async (req, res) => {
    const ip = req.ip || req.socket.remoteAddress || 'unknown';
    if (isRateLimited(`reg:${ip}`)) {
      return res.status(429).json({ ok: false, error: 'Thao tác quá nhiều lần. Vui lòng thử lại sau 15 phút.' });
    }

    const username = normalizeUsername(req.body?.username);
    const password = String(req.body?.password || '');
    const fullName = String(req.body?.fullName || '').trim().slice(0, 80);
    const nodeId = normalizeNodeId(req.body?.nodeId || '');
    const claimPin = String(req.body?.claimPin || '').trim();
    const deviceName = String(req.body?.deviceName || '').trim().slice(0, 60);

    if (!/^[a-z0-9_.-]{3,32}$/.test(username)) {
      return res.status(400).json({
        ok: false,
        error: 'Tên tài khoản dài 3-32 ký tự, chỉ gồm chữ thường, số và _ . -'
      });
    }
    if (password.length < 6) {
      return res.status(400).json({ ok: false, error: 'Mật khẩu tối thiểu 6 ký tự.' });
    }

    // Nếu khách nhập kèm mã vòng đeo lúc đăng ký -> kiểm tra hợp lệ trước khi tạo tài khoản
    if (nodeId || claimPin) {
      if (!nodeId || !claimPin) {
        return res.status(400).json({ ok: false, error: 'Vui lòng nhập đủ cả Mã vòng đeo và Mã kích hoạt (PIN).' });
      }
      const check = await db.verifyClaimable(nodeId, claimPin, username);
      if (!check.ok) {
        recordLoginFailure(`reg:${ip}`);
        return res.status(check.status).json({ ok: false, error: check.error });
      }
    }

    let createdUser;
    try {
      createdUser = await db.createUser({ username, password, fullName, role: 'customer' });
    } catch (err) {
      if (err.code === 'DUPLICATE') {
        return res.status(409).json({ ok: false, error: `Tài khoản "${username}" đã được sử dụng.` });
      }
      throw err;
    }

    let device = null;
    if (nodeId && claimPin) {
      const claimed = await db.claimDevice({ nodeId, claimPin, username: createdUser.username, name: deviceName });
      if (claimed.ok) device = claimed.device;
    }

    clearLoginFailures(`reg:${ip}`);
    setSessionCookie(req, res, createdUser);

    return res.status(201).json({
      ok: true,
      user: { username: createdUser.username, fullName: createdUser.fullName, role: createdUser.role },
      device
    });
  })
);

app.post(
  '/api/login',
  wrap(async (req, res) => {
    const ip = req.ip || req.socket.remoteAddress || 'unknown';
    if (isRateLimited(ip)) {
      return res.status(429).json({ ok: false, error: 'Thử sai quá nhiều lần. Vui lòng chờ 15 phút.' });
    }

    const username = normalizeUsername(req.body?.username);
    const password = String(req.body?.password || '');

    const user = username ? await db.getUserByUsername(username) : null;
    if (!user || !verifyPassword(password, user.passwordHash)) {
      recordLoginFailure(ip);
      return res.status(401).json({ ok: false, error: 'Sai tài khoản hoặc mật khẩu.' });
    }

    clearLoginFailures(ip);
    setSessionCookie(req, res, user);
    return res.json({
      ok: true,
      user: { username: user.username, fullName: user.fullName, role: user.role }
    });
  })
);

app.post('/api/logout', (req, res) => {
  const isHttps = req.secure || req.get('x-forwarded-proto') === 'https';
  const cookieFlags = [`${SESSION_COOKIE}=`, 'HttpOnly', 'SameSite=Lax', 'Path=/', 'Max-Age=0'];
  if (isHttps) cookieFlags.push('Secure');
  res.setHeader('Set-Cookie', cookieFlags.join('; '));
  return res.json({ ok: true });
});

app.get('/api/me', requireUser, (req, res) => {
  res.json({ ok: true, user: req.user, dbMode });
});

// ─── TRANG CHỦ DASHBOARD (BẮT BUỘC ĐĂNG NHẬP) ────────────────
app.get(
  ['/', '/index.html'],
  wrap(async (req, res) => {
    if (!(await getAuthenticatedUser(req))) {
      return res.redirect('/login');
    }
    return res.sendFile(path.join(__dirname, 'public', 'index.html'));
  })
);

// ─── API DỮ LIỆU THEO QUYỀN THIẾT BỊ ─────────────────────────
app.get(
  '/api/state',
  requireUser,
  wrap(async (req, res) => {
    const devices = await db.listDevicesForUser(req.user);
    const requested = normalizeNodeId(req.query.nodeId);
    const selected = devices.find((d) => d.nodeId === requested) || devices[0] || null;
    const history = selected ? await db.getHistory(selected.nodeId) : [];

    res.json({
      user: req.user,
      dbMode,
      devices,
      selectedNodeId: selected ? selected.nodeId : null,
      history
    });
  })
);

app.get(
  '/api/history',
  requireUser,
  wrap(async (req, res) => {
    const nodeId = normalizeNodeId(req.query.nodeId);
    const device = nodeId ? await db.getDevice(nodeId) : null;
    if (!device || !canAccessDevice(req.user, device)) {
      return res.status(403).json({ ok: false, error: 'Khong co quyen xem thiet bi nay' });
    }
    const history = await db.getHistory(device.nodeId);
    return res.json({ ok: true, nodeId: device.nodeId, history });
  })
);

// Khách hàng tự kích hoạt / liên kết vòng đeo vào tài khoản bằng Mã + PIN trên hộp
app.post(
  '/api/devices/claim',
  requireUser,
  wrap(async (req, res) => {
    const ip = req.ip || req.socket.remoteAddress || 'unknown';
    if (isRateLimited(`claim:${ip}`)) {
      return res.status(429).json({ ok: false, error: 'Nhập sai mã PIN quá nhiều lần. Vui lòng thử lại sau 15 phút.' });
    }

    const nodeId = normalizeNodeId(req.body?.nodeId || '');
    const claimPin = String(req.body?.claimPin || '').trim();
    const name = String(req.body?.name || '').trim().slice(0, 60);

    if (!nodeId || !claimPin) {
      return res.status(400).json({ ok: false, error: 'Vui lòng nhập đầy đủ Mã vòng đeo và Mã PIN.' });
    }

    const result = await db.claimDevice({
      nodeId,
      claimPin,
      username: req.user.username,
      name
    });

    if (!result.ok) {
      if (result.status === 403 || result.status === 404) {
        recordLoginFailure(`claim:${ip}`);
      }
      return res.status(result.status).json({ ok: false, error: result.error });
    }

    clearLoginFailures(`claim:${ip}`);
    return res.json({ ok: true, device: result.device });
  })
);

// Endpoint cho ESP32 Gateway (x-api-key) hoặc nút Test của người dùng đã đăng nhập
app.post(
  '/api/telemetry',
  requireGatewayOrUser,
  wrap(async (req, res) => {
    const body = req.body || {};
    const nodeId = normalizeNodeId(body.nodeId || 'NODE_01') || 'NODE_01';
    const rawStatus = String(body.status || 'GPS').trim().toUpperCase();
    const status = ['ALERT', 'SAFE', 'GPS', 'SETFENCE'].includes(rawStatus) ? rawStatus : 'GPS';

    // Nếu gọi từ trình duyệt (không phải Gateway), chỉ cho phép gửi lên thiết bị mình sở hữu
    if (!req.isGateway) {
      const existing = await db.getDevice(nodeId);
      if (!existing || !canAccessDevice(req.user, existing)) {
        return res.status(403).json({ ok: false, error: 'Khong co quyen gui du lieu cho thiet bi nay' });
      }
    }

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
    const isAlert = status === 'ALERT';

    const { device, record, fenceUpdated } = await db.recordTelemetry({
      nodeId,
      status,
      isAlert,
      lat,
      lng,
      hdop,
      satellites,
      rssi,
      snr,
      uptime
    });

    const tag = status === 'SETFENCE' ? '[SETFENCE]' : isAlert ? '[ALERT]' : `[${status}]`;
    console.log(
      `${tag} ${nodeId} | ${record.lat}, ${record.lng} | Cach tam: ${record.distanceM} m | RSSI: ${rssi ?? '--'} dBm`
    );

    if (fenceUpdated) {
      broadcastToDevice(device, { type: 'fence', device });
    }
    broadcastToDevice(device, {
      type: 'telemetry',
      device,
      node: record
    });

    return res.json({ ok: true, node: record, device, fenceUpdated });
  })
);

// Cập nhật vùng hiển thị cho đúng thiết bị được chọn
app.post(
  '/api/fence',
  requireUser,
  wrap(async (req, res) => {
    const nodeId = normalizeNodeId(req.body?.nodeId || 'NODE_01');
    const lat = Number(req.body?.lat);
    const lng = Number(req.body?.lng);
    const radiusM = Number(req.body?.radiusM);

    if (!nodeId || !Number.isFinite(lat) || !Number.isFinite(lng) || !Number.isFinite(radiusM) || radiusM <= 0) {
      return res.status(400).json({ ok: false, error: 'Thong so vung an toan khong hop le' });
    }

    const existing = await db.getDevice(nodeId);
    if (!existing || !canAccessDevice(req.user, existing)) {
      return res.status(403).json({ ok: false, error: 'Khong co quyen sua thiet bi nay' });
    }

    const updated = await db.updateFence(nodeId, { lat, lng, radiusM });
    broadcastToDevice(updated, { type: 'fence', device: updated });

    return res.json({ ok: true, device: updated, fence: updated.fence });
  })
);

// Xóa lịch sử di chuyển của thiết bị được chọn
app.delete(
  '/api/history',
  requireUser,
  wrap(async (req, res) => {
    const nodeId = normalizeNodeId(req.query.nodeId || req.body?.nodeId || 'NODE_01');
    const existing = await db.getDevice(nodeId);
    if (!existing || !canAccessDevice(req.user, existing)) {
      return res.status(403).json({ ok: false, error: 'Khong co quyen xoa lich su thiet bi nay' });
    }

    await db.clearHistory(nodeId);
    broadcastToDevice(existing, { type: 'reset_history', nodeId });

    return res.json({ ok: true, nodeId });
  })
);

// ─── API QUẢN TRỊ KHÁCH HÀNG & THIẾT BỊ (CHỈ ADMIN) ──────────
app.get(
  '/api/admin/users',
  requireUser,
  requireAdmin,
  wrap(async (_req, res) => {
    const users = await db.listUsers();
    const devices = await db.listDevicesForUser({ role: 'admin' }, true);
    res.json({ ok: true, users, devices });
  })
);

app.post(
  '/api/admin/users',
  requireUser,
  requireAdmin,
  wrap(async (req, res) => {
    const username = normalizeUsername(req.body?.username);
    const password = String(req.body?.password || '');
    const fullName = String(req.body?.fullName || '').trim().slice(0, 80);
    const nodeId = normalizeNodeId(req.body?.nodeId || '');
    const deviceName = String(req.body?.deviceName || '').trim().slice(0, 60);

    if (!/^[a-z0-9_.-]{3,32}$/.test(username)) {
      return res.status(400).json({
        ok: false,
        error: 'Tên tài khoản dài 3-32 ký tự, chỉ gồm chữ thường, số và _ . -'
      });
    }
    if (password.length < 6) {
      return res.status(400).json({ ok: false, error: 'Mật khẩu tối thiểu 6 ký tự.' });
    }
    if (nodeId && !/^[A-Z0-9_-]{2,24}$/.test(nodeId)) {
      return res.status(400).json({ ok: false, error: 'Mã thiết bị không hợp lệ (ví dụ: NODE_02).' });
    }

    let createdUser;
    try {
      createdUser = await db.createUser({ username, password, fullName, role: 'customer' });
    } catch (err) {
      if (err.code === 'DUPLICATE') {
        return res.status(409).json({ ok: false, error: `Tài khoản "${username}" đã tồn tại.` });
      }
      throw err;
    }

    let device = null;
    if (nodeId) {
      device = await db.assignDevice(nodeId, createdUser.username, deviceName || nodeId);
    }

    return res.status(201).json({
      ok: true,
      user: {
        username: createdUser.username,
        fullName: createdUser.fullName,
        role: createdUser.role,
        createdAt: createdUser.createdAt
      },
      device
    });
  })
);

app.post(
  '/api/admin/users/:username/password',
  requireUser,
  requireAdmin,
  wrap(async (req, res) => {
    const username = normalizeUsername(req.params.username);
    const password = String(req.body?.password || '');
    if (password.length < 6) {
      return res.status(400).json({ ok: false, error: 'Mật khẩu mới tối thiểu 6 ký tự.' });
    }
    const ok = await db.updateUserPassword(username, password);
    if (!ok) return res.status(404).json({ ok: false, error: 'Không tìm thấy tài khoản.' });
    return res.json({ ok: true });
  })
);

app.delete(
  '/api/admin/users/:username',
  requireUser,
  requireAdmin,
  wrap(async (req, res) => {
    const username = normalizeUsername(req.params.username);
    if (username === req.user.username) {
      return res.status(400).json({ ok: false, error: 'Không thể tự xóa tài khoản quản trị đang đăng nhập.' });
    }
    const ok = await db.deleteUser(username);
    if (!ok) return res.status(404).json({ ok: false, error: 'Không tìm thấy tài khoản.' });
    return res.json({ ok: true });
  })
);

app.post(
  '/api/admin/devices',
  requireUser,
  requireAdmin,
  wrap(async (req, res) => {
    const nodeId = normalizeNodeId(req.body?.nodeId);
    const ownerUsername = normalizeUsername(req.body?.ownerUsername || '');
    const name = req.body?.name !== undefined ? String(req.body.name).trim().slice(0, 60) : undefined;
    const claimPin = String(req.body?.claimPin || '').trim();

    if (!/^[A-Z0-9_-]{2,24}$/.test(nodeId)) {
      return res.status(400).json({ ok: false, error: 'Mã thiết bị không hợp lệ (ví dụ: NODE_01).' });
    }
    if (claimPin && !/^[0-9]{4,12}$/.test(claimPin)) {
      return res.status(400).json({ ok: false, error: 'Mã kích hoạt PIN phải gồm 4-12 chữ số (hoặc để trống để tự sinh).' });
    }
    if (ownerUsername) {
      const owner = await db.getUserByUsername(ownerUsername);
      if (!owner) {
        return res.status(404).json({ ok: false, error: `Không tìm thấy khách hàng "${ownerUsername}".` });
      }
    }

    const device = await db.assignDevice(nodeId, ownerUsername || null, name, claimPin);
    return res.json({ ok: true, device });
  })
);

app.delete(
  '/api/admin/devices/:nodeId',
  requireUser,
  requireAdmin,
  wrap(async (req, res) => {
    const nodeId = normalizeNodeId(req.params.nodeId);
    const ok = await db.deleteDevice(nodeId);
    if (!ok) return res.status(404).json({ ok: false, error: 'Không tìm thấy thiết bị.' });
    return res.json({ ok: true });
  })
);

// Xử lý lỗi chung
app.use((err, _req, res, _next) => {
  console.error('[ERR]', err);
  res.status(500).json({ ok: false, error: 'Lỗi hệ thống nội bộ.' });
});

server.on('error', (err) => {
  if (err.code === 'EADDRINUSE') {
    console.error(`[LOI] Cong ${PORT} dang bi chuong trinh khac su dung.`);
  } else {
    console.error('[LOI SERVER]', err);
  }
  process.exit(1);
});

async function start() {
  const info = await db.init({ adminUser: ADMIN_USER, adminPass: ADMIN_PASS });
  dbMode = info.mode;

  server.listen(PORT, '0.0.0.0', () => {
    console.log('====================================================');
    console.log(' SERVER GIAM SAT VONG DEO LORA + GPS DANG CHAY');
    console.log('====================================================');
    console.log(` -> Luu tru du lieu  : ${dbMode === 'postgres' ? 'PostgreSQL Cloud (vinh vien)' : 'File cuc bo data/db.json (chi dung test local)'}`);
    if (process.env.RENDER && dbMode !== 'postgres') {
      console.warn(' [CANH BAO] Dang chay tren Render ma chua dat DATABASE_URL -> tai khoan moi tao se mat khi restart!');
    }
    console.log(` -> Mo tren may tinh : http://localhost:${PORT}`);
    const ips = getLocalIPv4List();
    for (const item of ips) {
      console.log(` -> Mang LAN (${item.name}): http://${item.address}:${PORT}`);
    }
    console.log(` -> API cho ESP32    : POST /api/telemetry (x-api-key)`);
    console.log(` -> Quan tri vien    : "${ADMIN_USER}"`);
    console.log('====================================================\n');
  });
}

start().catch((err) => {
  console.error('[LOI KHOI DONG DB]', err);
  process.exit(1);
});
