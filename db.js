const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { Pool } = require('pg');

const DATA_DIR = path.join(__dirname, 'data');
const LOCAL_DB_FILE = path.join(DATA_DIR, 'db.json');
const MAX_HISTORY_PER_DEVICE = 300;

// ─── Haversine tính khoảng cách (mét) ───────────────────────
function haversineDistance(lat1, lon1, lat2, lon2) {
  const R = 6371000.0;
  const toRad = (deg) => (deg * Math.PI) / 180;
  const dLat = toRad(lat2 - lat1);
  const dLon = toRad(lon2 - lon1);
  const a =
    Math.sin(dLat / 2) * Math.sin(dLat / 2) +
    Math.cos(toRad(lat1)) * Math.cos(toRad(lat2)) * Math.sin(dLon / 2) * Math.sin(dLon / 2);
  const c = 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
  return Number((R * c).toFixed(1));
}

// ─── Băm mật khẩu an toàn bằng scrypt + salt ngẫu nhiên ─────
function hashPassword(plain) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(String(plain), salt, 64).toString('hex');
  return `scrypt$${salt}$${derived}`;
}

function verifyPassword(plain, stored) {
  if (!stored || typeof stored !== 'string') return false;
  const parts = stored.split('$');
  if (parts.length !== 3 || parts[0] !== 'scrypt') return false;
  const [, salt, keyHex] = parts;
  const derived = crypto.scryptSync(String(plain), salt, 64);
  const expected = Buffer.from(keyHex, 'hex');
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

function normalizeUsername(raw) {
  return String(raw || '').trim().toLowerCase();
}

function normalizeNodeId(raw) {
  return String(raw || '').trim().toUpperCase().slice(0, 24);
}

// ─── Định dạng chuẩn hóa trả về cho API ──────────────────────
function formatDeviceRow(row) {
  if (!row) return null;
  const hasTelemetry = row.last_lat !== null && row.last_lat !== undefined;
  return {
    nodeId: row.node_id,
    name: row.name || row.node_id,
    ownerUsername: row.owner_username || null,
    fence: {
      lat: Number(row.fence_lat),
      lng: Number(row.fence_lng),
      radiusM: Number(row.fence_radius_m)
    },
    latest: hasTelemetry
      ? {
          nodeId: row.node_id,
          status: row.last_status || 'GPS',
          isAlert: Boolean(row.is_alert),
          lat: Number(row.last_lat),
          lng: Number(row.last_lng),
          distanceM: Number(row.last_distance_m ?? 0),
          hdop: row.last_hdop !== null && row.last_hdop !== undefined ? Number(row.last_hdop) : null,
          satellites: row.last_satellites !== null && row.last_satellites !== undefined ? Number(row.last_satellites) : null,
          rssi: row.last_rssi !== null && row.last_rssi !== undefined ? Number(row.last_rssi) : null,
          snr: row.last_snr !== null && row.last_snr !== undefined ? Number(row.last_snr) : null,
          uptime: row.last_uptime !== null && row.last_uptime !== undefined ? Number(row.last_uptime) : null,
          timestamp: row.last_seen instanceof Date ? row.last_seen.toISOString() : row.last_seen
        }
      : null
  };
}

function formatHistoryRow(row) {
  return {
    nodeId: row.node_id,
    status: row.status,
    isAlert: Boolean(row.is_alert),
    lat: Number(row.lat),
    lng: Number(row.lng),
    distanceM: Number(row.distance_m),
    hdop: row.hdop !== null && row.hdop !== undefined ? Number(row.hdop) : null,
    satellites: row.satellites !== null && row.satellites !== undefined ? Number(row.satellites) : null,
    rssi: row.rssi !== null && row.rssi !== undefined ? Number(row.rssi) : null,
    snr: row.snr !== null && row.snr !== undefined ? Number(row.snr) : null,
    uptime: row.uptime !== null && row.uptime !== undefined ? Number(row.uptime) : null,
    timestamp: row.created_at instanceof Date ? row.created_at.toISOString() : row.created_at
  };
}

// ═════════════════════════════════════════════════════════════
//  BACKEND 1: POSTGRESQL (Neon / Supabase / Render Postgres)
// ═════════════════════════════════════════════════════════════
function createPostgresStore(connectionString, defaultFence) {
  const isLocal = /localhost|127\.0\.0\.1/i.test(connectionString);
  const pool = new Pool({
    connectionString,
    ssl: isLocal ? false : { rejectUnauthorized: false },
    max: 5,
    idleTimeoutMillis: 30000
  });

  async function init({ adminUser, adminPass }) {
    await pool.query(`
      CREATE TABLE IF NOT EXISTS users (
        username TEXT PRIMARY KEY,
        password_hash TEXT NOT NULL,
        full_name TEXT NOT NULL DEFAULT '',
        role TEXT NOT NULL DEFAULT 'customer',
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );

      CREATE TABLE IF NOT EXISTS devices (
        node_id TEXT PRIMARY KEY,
        name TEXT NOT NULL DEFAULT '',
        owner_username TEXT REFERENCES users(username) ON DELETE SET NULL,
        fence_lat DOUBLE PRECISION NOT NULL,
        fence_lng DOUBLE PRECISION NOT NULL,
        fence_radius_m DOUBLE PRECISION NOT NULL,
        last_status TEXT,
        is_alert BOOLEAN NOT NULL DEFAULT FALSE,
        last_lat DOUBLE PRECISION,
        last_lng DOUBLE PRECISION,
        last_distance_m DOUBLE PRECISION,
        last_hdop DOUBLE PRECISION,
        last_satellites INTEGER,
        last_rssi INTEGER,
        last_snr DOUBLE PRECISION,
        last_uptime BIGINT,
        last_seen TIMESTAMPTZ
      );

      CREATE TABLE IF NOT EXISTS telemetry_history (
        id BIGSERIAL PRIMARY KEY,
        node_id TEXT NOT NULL REFERENCES devices(node_id) ON DELETE CASCADE,
        status TEXT NOT NULL,
        is_alert BOOLEAN NOT NULL DEFAULT FALSE,
        lat DOUBLE PRECISION NOT NULL,
        lng DOUBLE PRECISION NOT NULL,
        distance_m DOUBLE PRECISION NOT NULL,
        hdop DOUBLE PRECISION,
        satellites INTEGER,
        rssi INTEGER,
        snr DOUBLE PRECISION,
        uptime BIGINT,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );

      CREATE INDEX IF NOT EXISTS idx_telemetry_node_id_desc
        ON telemetry_history (node_id, id DESC);
    `);

    // Bảo đảm tài khoản admin khởi tạo luôn tồn tại và đồng bộ mật khẩu từ biến môi trường
    const u = normalizeUsername(adminUser);
    const existing = await pool.query('SELECT username, password_hash FROM users WHERE username = $1', [u]);
    if (existing.rowCount === 0) {
      await pool.query(
        'INSERT INTO users (username, password_hash, full_name, role) VALUES ($1, $2, $3, $4)',
        [u, hashPassword(adminPass), 'Quản trị viên', 'admin']
      );
    } else if (!verifyPassword(adminPass, existing.rows[0].password_hash)) {
      await pool.query('UPDATE users SET password_hash = $1, role = $2 WHERE username = $3', [
        hashPassword(adminPass),
        'admin',
        u
      ]);
    }

    // Nếu chưa có thiết bị nào, tạo sẵn NODE_01 mặc định khớp với Node.ino
    const devCount = await pool.query('SELECT COUNT(*)::int AS c FROM devices');
    if (devCount.rows[0].c === 0) {
      await pool.query(
        `INSERT INTO devices (node_id, name, owner_username, fence_lat, fence_lng, fence_radius_m)
         VALUES ($1, $2, NULL, $3, $4, $5) ON CONFLICT DO NOTHING`,
        ['NODE_01', 'Vòng đeo 01', defaultFence.lat, defaultFence.lng, defaultFence.radiusM]
      );
    }

    return { mode: 'postgres' };
  }

  async function getUserByUsername(username) {
    const u = normalizeUsername(username);
    const res = await pool.query(
      'SELECT username, password_hash, full_name, role, created_at FROM users WHERE username = $1',
      [u]
    );
    if (res.rowCount === 0) return null;
    const r = res.rows[0];
    return {
      username: r.username,
      passwordHash: r.password_hash,
      fullName: r.full_name,
      role: r.role,
      createdAt: r.created_at instanceof Date ? r.created_at.toISOString() : r.created_at
    };
  }

  async function listUsers() {
    const uRes = await pool.query(
      'SELECT username, full_name, role, created_at FROM users ORDER BY role ASC, created_at DESC'
    );
    const dRes = await pool.query('SELECT node_id, name, owner_username FROM devices ORDER BY node_id ASC');
    const byOwner = {};
    for (const d of dRes.rows) {
      if (!d.owner_username) continue;
      if (!byOwner[d.owner_username]) byOwner[d.owner_username] = [];
      byOwner[d.owner_username].push({ nodeId: d.node_id, name: d.name || d.node_id });
    }
    return uRes.rows.map((r) => ({
      username: r.username,
      fullName: r.full_name,
      role: r.role,
      createdAt: r.created_at instanceof Date ? r.created_at.toISOString() : r.created_at,
      devices: byOwner[r.username] || []
    }));
  }

  async function createUser({ username, password, fullName = '', role = 'customer' }) {
    const u = normalizeUsername(username);
    try {
      await pool.query(
        'INSERT INTO users (username, password_hash, full_name, role) VALUES ($1, $2, $3, $4)',
        [u, hashPassword(password), String(fullName || '').trim(), role === 'admin' ? 'admin' : 'customer']
      );
    } catch (err) {
      if (err.code === '23505') {
        const dup = new Error('Ten tai khoan da ton tai');
        dup.code = 'DUPLICATE';
        throw dup;
      }
      throw err;
    }
    return getUserByUsername(u);
  }

  async function updateUserPassword(username, newPassword) {
    const u = normalizeUsername(username);
    const res = await pool.query('UPDATE users SET password_hash = $1 WHERE username = $2', [
      hashPassword(newPassword),
      u
    ]);
    return res.rowCount > 0;
  }

  async function deleteUser(username) {
    const u = normalizeUsername(username);
    const res = await pool.query('DELETE FROM users WHERE username = $1', [u]);
    return res.rowCount > 0;
  }

  async function getDevice(nodeId) {
    const id = normalizeNodeId(nodeId);
    const res = await pool.query('SELECT * FROM devices WHERE node_id = $1', [id]);
    return formatDeviceRow(res.rows[0]);
  }

  async function listDevicesForUser(user) {
    if (user.role === 'admin') {
      const res = await pool.query('SELECT * FROM devices ORDER BY node_id ASC');
      return res.rows.map(formatDeviceRow);
    }
    const res = await pool.query('SELECT * FROM devices WHERE owner_username = $1 ORDER BY node_id ASC', [
      normalizeUsername(user.username)
    ]);
    return res.rows.map(formatDeviceRow);
  }

  async function assignDevice(nodeId, ownerUsername, name) {
    const id = normalizeNodeId(nodeId);
    const owner = ownerUsername ? normalizeUsername(ownerUsername) : null;
    const cleanName = name ? String(name).trim() : id;

    const existing = await pool.query('SELECT node_id, name FROM devices WHERE node_id = $1', [id]);
    if (existing.rowCount === 0) {
      await pool.query(
        `INSERT INTO devices (node_id, name, owner_username, fence_lat, fence_lng, fence_radius_m)
         VALUES ($1, $2, $3, $4, $5, $6)`,
        [id, cleanName, owner, defaultFence.lat, defaultFence.lng, defaultFence.radiusM]
      );
    } else {
      const nextName = name !== undefined && String(name).trim() ? String(name).trim() : existing.rows[0].name;
      await pool.query('UPDATE devices SET owner_username = $1, name = $2 WHERE node_id = $3', [
        owner,
        nextName,
        id
      ]);
    }
    return getDevice(id);
  }

  async function deleteDevice(nodeId) {
    const id = normalizeNodeId(nodeId);
    const res = await pool.query('DELETE FROM devices WHERE node_id = $1', [id]);
    return res.rowCount > 0;
  }

  async function updateFence(nodeId, { lat, lng, radiusM }) {
    const id = normalizeNodeId(nodeId);
    const existing = await getDevice(id);
    if (!existing) return null;

    let newDist = existing.latest ? haversineDistance(existing.latest.lat, existing.latest.lng, lat, lng) : null;
    await pool.query(
      `UPDATE devices
       SET fence_lat = $1, fence_lng = $2, fence_radius_m = $3,
           last_distance_m = COALESCE($4, last_distance_m)
       WHERE node_id = $5`,
      [Number(lat.toFixed(6)), Number(lng.toFixed(6)), Number(radiusM.toFixed(1)), newDist, id]
    );
    return getDevice(id);
  }

  async function recordTelemetry({ nodeId, status, isAlert, lat, lng, hdop, satellites, rssi, snr, uptime }) {
    const id = normalizeNodeId(nodeId) || 'NODE_01';
    let dev = await getDevice(id);
    if (!dev) {
      await pool.query(
        `INSERT INTO devices (node_id, name, owner_username, fence_lat, fence_lng, fence_radius_m)
         VALUES ($1, $2, NULL, $3, $4, $5) ON CONFLICT DO NOTHING`,
        [id, id, defaultFence.lat, defaultFence.lng, defaultFence.radiusM]
      );
      dev = await getDevice(id);
    }

    const cleanLat = Number(lat.toFixed(6));
    const cleanLng = Number(lng.toFixed(6));
    const distanceM = haversineDistance(cleanLat, cleanLng, dev.fence.lat, dev.fence.lng);
    const now = new Date();

    await pool.query(
      `UPDATE devices
       SET last_status = $1, is_alert = $2, last_lat = $3, last_lng = $4,
           last_distance_m = $5, last_hdop = $6, last_satellites = $7,
           last_rssi = $8, last_snr = $9, last_uptime = $10, last_seen = $11
       WHERE node_id = $12`,
      [status, Boolean(isAlert), cleanLat, cleanLng, distanceM, hdop, satellites, rssi, snr, uptime, now, id]
    );

    const ins = await pool.query(
      `INSERT INTO telemetry_history
        (node_id, status, is_alert, lat, lng, distance_m, hdop, satellites, rssi, snr, uptime, created_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
       RETURNING *`,
      [id, status, Boolean(isAlert), cleanLat, cleanLng, distanceM, hdop, satellites, rssi, snr, uptime, now]
    );

    // Giữ tối đa 300 bản ghi gần nhất cho mỗi thiết bị để tiết kiệm dung lượng Free tier
    await pool.query(
      `DELETE FROM telemetry_history
       WHERE node_id = $1 AND id NOT IN (
         SELECT id FROM telemetry_history WHERE node_id = $1 ORDER BY id DESC LIMIT $2
       )`,
      [id, MAX_HISTORY_PER_DEVICE]
    );

    const updatedDevice = await getDevice(id);
    return { device: updatedDevice, record: formatHistoryRow(ins.rows[0]) };
  }

  async function getHistory(nodeId, limit = MAX_HISTORY_PER_DEVICE) {
    const id = normalizeNodeId(nodeId);
    const res = await pool.query(
      `SELECT * FROM (
         SELECT * FROM telemetry_history WHERE node_id = $1 ORDER BY id DESC LIMIT $2
       ) sub ORDER BY id ASC`,
      [id, limit]
    );
    return res.rows.map(formatHistoryRow);
  }

  async function clearHistory(nodeId) {
    const id = normalizeNodeId(nodeId);
    await pool.query('DELETE FROM telemetry_history WHERE node_id = $1', [id]);
  }

  async function close() {
    await pool.end();
  }

  return {
    init,
    getUserByUsername,
    listUsers,
    createUser,
    updateUserPassword,
    deleteUser,
    getDevice,
    listDevicesForUser,
    assignDevice,
    deleteDevice,
    updateFence,
    recordTelemetry,
    getHistory,
    clearHistory,
    close
  };
}

// ═════════════════════════════════════════════════════════════
//  BACKEND 2: FILE JSON CỤC BỘ (dùng khi chưa cấu hình DATABASE_URL)
// ═════════════════════════════════════════════════════════════
function createLocalJsonStore(defaultFence) {
  let mem = { users: {}, devices: {}, history: {} };

  function loadFromDisk() {
    try {
      if (!fs.existsSync(LOCAL_DB_FILE)) return;
      const parsed = JSON.parse(fs.readFileSync(LOCAL_DB_FILE, 'utf8'));
      mem = {
        users: parsed?.users || {},
        devices: parsed?.devices || {},
        history: parsed?.history || {}
      };
    } catch (err) {
      console.error('[WARN] Khong doc duoc data/db.json, khoi tao moi:', err.message);
    }
  }

  function saveToDisk() {
    try {
      fs.mkdirSync(DATA_DIR, { recursive: true });
      fs.writeFileSync(LOCAL_DB_FILE, JSON.stringify(mem, null, 2), 'utf8');
    } catch (err) {
      console.error('[ERR] Loi luu data/db.json:', err.message);
    }
  }

  async function init({ adminUser, adminPass }) {
    loadFromDisk();
    const u = normalizeUsername(adminUser);
    if (!mem.users[u]) {
      mem.users[u] = {
        username: u,
        passwordHash: hashPassword(adminPass),
        fullName: 'Quản trị viên',
        role: 'admin',
        createdAt: new Date().toISOString()
      };
    } else if (!verifyPassword(adminPass, mem.users[u].passwordHash)) {
      mem.users[u].passwordHash = hashPassword(adminPass);
      mem.users[u].role = 'admin';
    }

    if (Object.keys(mem.devices).length === 0) {
      mem.devices['NODE_01'] = {
        node_id: 'NODE_01',
        name: 'Vòng đeo 01',
        owner_username: null,
        fence_lat: defaultFence.lat,
        fence_lng: defaultFence.lng,
        fence_radius_m: defaultFence.radiusM,
        last_status: null,
        is_alert: false,
        last_lat: null,
        last_lng: null,
        last_distance_m: null,
        last_hdop: null,
        last_satellites: null,
        last_rssi: null,
        last_snr: null,
        last_uptime: null,
        last_seen: null
      };
    }
    saveToDisk();
    return { mode: 'local' };
  }

  async function getUserByUsername(username) {
    const u = normalizeUsername(username);
    return mem.users[u] ? { ...mem.users[u] } : null;
  }

  async function listUsers() {
    const byOwner = {};
    for (const d of Object.values(mem.devices)) {
      if (!d.owner_username) continue;
      if (!byOwner[d.owner_username]) byOwner[d.owner_username] = [];
      byOwner[d.owner_username].push({ nodeId: d.node_id, name: d.name || d.node_id });
    }
    return Object.values(mem.users)
      .sort((a, b) => (a.role === b.role ? b.createdAt.localeCompare(a.createdAt) : a.role === 'admin' ? -1 : 1))
      .map((u) => ({
        username: u.username,
        fullName: u.fullName,
        role: u.role,
        createdAt: u.createdAt,
        devices: byOwner[u.username] || []
      }));
  }

  async function createUser({ username, password, fullName = '', role = 'customer' }) {
    const u = normalizeUsername(username);
    if (mem.users[u]) {
      const dup = new Error('Ten tai khoan da ton tai');
      dup.code = 'DUPLICATE';
      throw dup;
    }
    mem.users[u] = {
      username: u,
      passwordHash: hashPassword(password),
      fullName: String(fullName || '').trim(),
      role: role === 'admin' ? 'admin' : 'customer',
      createdAt: new Date().toISOString()
    };
    saveToDisk();
    return { ...mem.users[u] };
  }

  async function updateUserPassword(username, newPassword) {
    const u = normalizeUsername(username);
    if (!mem.users[u]) return false;
    mem.users[u].passwordHash = hashPassword(newPassword);
    saveToDisk();
    return true;
  }

  async function deleteUser(username) {
    const u = normalizeUsername(username);
    if (!mem.users[u]) return false;
    delete mem.users[u];
    for (const d of Object.values(mem.devices)) {
      if (d.owner_username === u) d.owner_username = null;
    }
    saveToDisk();
    return true;
  }

  async function getDevice(nodeId) {
    const id = normalizeNodeId(nodeId);
    return formatDeviceRow(mem.devices[id]);
  }

  async function listDevicesForUser(user) {
    const all = Object.values(mem.devices).sort((a, b) => a.node_id.localeCompare(b.node_id));
    if (user.role === 'admin') return all.map(formatDeviceRow);
    const u = normalizeUsername(user.username);
    return all.filter((d) => d.owner_username === u).map(formatDeviceRow);
  }

  async function assignDevice(nodeId, ownerUsername, name) {
    const id = normalizeNodeId(nodeId);
    const owner = ownerUsername ? normalizeUsername(ownerUsername) : null;
    if (!mem.devices[id]) {
      mem.devices[id] = {
        node_id: id,
        name: name ? String(name).trim() : id,
        owner_username: owner,
        fence_lat: defaultFence.lat,
        fence_lng: defaultFence.lng,
        fence_radius_m: defaultFence.radiusM,
        last_status: null,
        is_alert: false,
        last_lat: null,
        last_lng: null,
        last_distance_m: null,
        last_hdop: null,
        last_satellites: null,
        last_rssi: null,
        last_snr: null,
        last_uptime: null,
        last_seen: null
      };
    } else {
      mem.devices[id].owner_username = owner;
      if (name !== undefined && String(name).trim()) {
        mem.devices[id].name = String(name).trim();
      }
    }
    saveToDisk();
    return getDevice(id);
  }

  async function deleteDevice(nodeId) {
    const id = normalizeNodeId(nodeId);
    if (!mem.devices[id]) return false;
    delete mem.devices[id];
    delete mem.history[id];
    saveToDisk();
    return true;
  }

  async function updateFence(nodeId, { lat, lng, radiusM }) {
    const id = normalizeNodeId(nodeId);
    const d = mem.devices[id];
    if (!d) return null;
    d.fence_lat = Number(lat.toFixed(6));
    d.fence_lng = Number(lng.toFixed(6));
    d.fence_radius_m = Number(radiusM.toFixed(1));
    if (d.last_lat !== null && d.last_lng !== null) {
      d.last_distance_m = haversineDistance(d.last_lat, d.last_lng, d.fence_lat, d.fence_lng);
    }
    saveToDisk();
    return getDevice(id);
  }

  async function recordTelemetry({ nodeId, status, isAlert, lat, lng, hdop, satellites, rssi, snr, uptime }) {
    const id = normalizeNodeId(nodeId) || 'NODE_01';
    if (!mem.devices[id]) {
      await assignDevice(id, null, id);
    }
    const d = mem.devices[id];
    const cleanLat = Number(lat.toFixed(6));
    const cleanLng = Number(lng.toFixed(6));
    const distanceM = haversineDistance(cleanLat, cleanLng, d.fence_lat, d.fence_lng);
    const nowIso = new Date().toISOString();

    d.last_status = status;
    d.is_alert = Boolean(isAlert);
    d.last_lat = cleanLat;
    d.last_lng = cleanLng;
    d.last_distance_m = distanceM;
    d.last_hdop = hdop;
    d.last_satellites = satellites;
    d.last_rssi = rssi;
    d.last_snr = snr;
    d.last_uptime = uptime;
    d.last_seen = nowIso;

    const rec = {
      node_id: id,
      status,
      is_alert: Boolean(isAlert),
      lat: cleanLat,
      lng: cleanLng,
      distance_m: distanceM,
      hdop,
      satellites,
      rssi,
      snr,
      uptime,
      created_at: nowIso
    };
    if (!mem.history[id]) mem.history[id] = [];
    mem.history[id].push(rec);
    if (mem.history[id].length > MAX_HISTORY_PER_DEVICE) {
      mem.history[id] = mem.history[id].slice(-MAX_HISTORY_PER_DEVICE);
    }
    saveToDisk();

    return { device: formatDeviceRow(d), record: formatHistoryRow(rec) };
  }

  async function getHistory(nodeId, limit = MAX_HISTORY_PER_DEVICE) {
    const id = normalizeNodeId(nodeId);
    const list = mem.history[id] || [];
    return list.slice(-limit).map(formatHistoryRow);
  }

  async function clearHistory(nodeId) {
    const id = normalizeNodeId(nodeId);
    mem.history[id] = [];
    saveToDisk();
  }

  async function close() {}

  return {
    init,
    getUserByUsername,
    listUsers,
    createUser,
    updateUserPassword,
    deleteUser,
    getDevice,
    listDevicesForUser,
    assignDevice,
    deleteDevice,
    updateFence,
    recordTelemetry,
    getHistory,
    clearHistory,
    close
  };
}

function createDatabase(defaultFence) {
  const url = String(process.env.DATABASE_URL || '').trim();
  if (url) {
    return createPostgresStore(url, defaultFence);
  }
  return createLocalJsonStore(defaultFence);
}

module.exports = {
  createDatabase,
  hashPassword,
  verifyPassword,
  haversineDistance,
  normalizeUsername,
  normalizeNodeId
};
