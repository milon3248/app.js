require('dotenv').config();
const express = require('express');
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');

const app = express();
app.use(express.json());

// Basic CORS for browser / WebView frontend
app.use((req, res, next) => {
  res.header('Access-Control-Allow-Origin', '*');
  res.header('Access-Control-Allow-Headers', 'Origin, X-Requested-With, Content-Type, Accept, Authorization');
  res.header('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS');
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
});

// Environment Variables
const PORT = Number(process.env.PORT || 3000);
const JWT_SECRET = process.env.JWT_SECRET;
const CPX_SECURE_HASH = process.env.CPX_SECURE_HASH || '';
const ADMIN_SEED_KEY = process.env.ADMIN_SEED_KEY || '';

function parsePositiveNumber(val, fallback) {
  const n = Number(val);
  return Number.isFinite(n) && n > 0 ? n : fallback;
}

const COINS_PER_USD = parsePositiveNumber(process.env.COINS_PER_USD, 1000);
const MIN_WITHDRAW_COINS = parsePositiveNumber(process.env.MIN_WITHDRAW_COINS, 1000);
const REFERRAL_COMMISSION_RATE = Math.min(
  Math.max(Number(process.env.REFERRAL_COMMISSION_RATE ?? 0.05), 0),
  1
);

if (!JWT_SECRET) {
  console.error('FATAL: JWT_SECRET is missing in environment variables.');
  process.exit(1);
}

// PostgreSQL SSL Configuration
const sslConfig =
  process.env.DB_SSL === 'false'
    ? false
    : {
        rejectUnauthorized: process.env.DB_SSL_REJECT_UNAUTHORIZED !== 'false',
        ...(process.env.DB_CA_CERT ? { ca: process.env.DB_CA_CERT } : {})
      };

// PostgreSQL Connection Pool
const pool = process.env.DATABASE_URL
  ? new Pool({
      connectionString: process.env.DATABASE_URL,
      ssl: sslConfig
    })
  : new Pool({
      host: process.env.DB_HOST,
      port: Number(process.env.DB_PORT || 5432),
      user: process.env.DB_USER,
      password: process.env.DB_PASSWORD,
      database: process.env.DB_NAME,
      max: 10,
      ssl: sslConfig
    });

// Helper: Auth Middleware
function authMiddleware(req, res, next) {
  const authHeader = req.headers.authorization || '';
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : null;
  if (!token) return res.status(401).json({ error: 'Unauthorized' });

  try {
    req.user = jwt.verify(token, JWT_SECRET);
    return next();
  } catch {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
}

// Helper: Generate Referral Code
function makeRefCode(username) {
  const clean = username.replace(/[^a-zA-Z0-9]/g, '').toUpperCase().slice(0, 6) || 'USER';
  const rand = crypto.randomBytes(2).toString('hex').toUpperCase();
  return `${clean}${rand}`;
}

// Helper: Positive Integer ID Check
function parseId(raw) {
  if (!/^\d+$/.test(String(raw || ''))) return null;
  const n = Number(raw);
  return Number.isSafeInteger(n) && n > 0 ? n : null;
}

// Auto-create missing PTC tables & seed 1 starter ad if empty
async function ensureSchemaAndSeed(client) {
  await client.query(`
    CREATE TABLE IF NOT EXISTS ptc_ads (
      id SERIAL PRIMARY KEY,
      title TEXT NOT NULL,
      target_url TEXT NOT NULL,
      duration_seconds INTEGER NOT NULL DEFAULT 5,
      reward_coins NUMERIC(12, 2) NOT NULL DEFAULT 10,
      is_active BOOLEAN NOT NULL DEFAULT TRUE
    )
  `);

  await client.query(`
    CREATE TABLE IF NOT EXISTS ptc_logs (
      id SERIAL PRIMARY KEY,
      user_id INTEGER NOT NULL,
      ad_id INTEGER NOT NULL REFERENCES ptc_ads(id) ON DELETE CASCADE,
      status TEXT NOT NULL DEFAULT 'started',
      started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      completed_at TIMESTAMPTZ
    )
  `);

  const countRes = await client.query('SELECT COUNT(*)::int AS cnt FROM ptc_ads');
  if (countRes.rows[0].cnt === 0) {
    await client.query(
      `INSERT INTO ptc_ads (title, target_url, duration_seconds, reward_coins, is_active)
       VALUES ($1, $2, $3, $4, TRUE)`,
      ['Starter PTC Ad', 'https://example.com', 5, 25]
    );
    console.log('Seeded default PTC ad.');
  }
}

// Health Check Route
app.get('/health', async (req, res) => {
  try {
    await pool.query('SELECT 1');
    res.status(200).json({ ok: true, db: 'up', coins_per_usd: COINS_PER_USD });
  } catch {
    res.status(500).json({ ok: false, db: 'down' });
  }
});

// ================= API ROUTES =================
const apiRouter = express.Router();

// Optional Seed Route (if you want to add more ads via reqbin)
apiRouter.post('/admin/seed-ad', async (req, res) => {
  if (ADMIN_SEED_KEY && req.headers['x-seed-key'] !== ADMIN_SEED_KEY) {
    return res.status(403).json({ error: 'Forbidden' });
  }
  const { title, target_url, duration_seconds, reward_coins } = req.body || {};
  try {
    const result = await pool.query(
      `INSERT INTO ptc_ads (title, target_url, duration_seconds, reward_coins, is_active)
       VALUES ($1, $2, $3, $4, TRUE)
       RETURNING id, title, target_url, duration_seconds, reward_coins, is_active`,
      [
        title || 'Demo Ad',
        target_url || 'https://example.com',
        Number(duration_seconds) || 5,
        Number(reward_coins) || 10
      ]
    );
    return res.status(201).json({ ok: true, ad: result.rows[0] });
  } catch (err) {
    return res.status(500).json({ ok: false, error: err.message });
  }
});

// Register + Referral Link
apiRouter.post('/auth/register', async (req, res) => {
  const { username, email, password, referral_code } = req.body || {};
  if (!username || !email || !password) {
    return res.status(400).json({ error: 'username, email, password required' });
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');

    let referredBy = null;
    if (referral_code) {
      const refRes = await client.query(
        'SELECT id FROM users WHERE referral_code = $1',
        [String(referral_code).trim().toUpperCase()]
      );
      if (refRes.rows.length > 0) {
        referredBy = refRes.rows[0].id;
      }
    }

    const passwordHash = await bcrypt.hash(String(password), 10);
    const ownRefCode = makeRefCode(String(username));
    const ip = req.headers['x-forwarded-for']?.split(',')[0]?.trim() || req.ip;

    const insertRes = await client.query(
      `INSERT INTO users (username, email, password_hash, referral_code, referred_by, last_ip)
       VALUES ($1, $2, $3, $4, $5, $6)
       RETURNING id, username, email, coin_balance, referral_code, referred_by`,
      [String(username).trim(), String(email).trim().toLowerCase(), passwordHash, ownRefCode, referredBy, ip]
    );

    await client.query('COMMIT');

    const user = insertRes.rows[0];
    const token = jwt.sign({ id: user.id, role: 'user' }, JWT_SECRET, { expiresIn: '7d' });
    return res.status(201).json({ token, user });
  } catch (err) {
    await client.query('ROLLBACK');
    if (err.code === '23505') {
      return res.status(409).json({ error: 'Username or email already exists' });
    }
    return res.status(500).json({ error: 'Registration failed' });
  } finally {
    client.release();
  }
});

// Login
apiRouter.post('/auth/login', async (req, res) => {
  const { email, password } = req.body || {};
  if (!email || !password) {
    return res.status(400).json({ error: 'email and password required' });
  }

  try {
    const result = await pool.query(
      `SELECT id, username, email, password_hash, role, coin_balance, referral_code, is_banned
       FROM users WHERE email = $1`,
      [String(email).trim().toLowerCase()]
    );

    if (result.rows.length === 0) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    const user = result.rows[0];
    if (user.is_banned) {
      return res.status(403).json({ error: 'Account is suspended' });
    }

    const ok = await bcrypt.compare(String(password), user.password_hash);
    if (!ok) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    const token = jwt.sign({ id: user.id, role: user.role }, JWT_SECRET, { expiresIn: '7d' });
    return res.json({
      token,
      user: {
        id: user.id,
        username: user.username,
        email: user.email,
        coin_balance: user.coin_balance,
        referral_code: user.referral_code
      }
    });
  } catch {
    return res.status(500).json({ error: 'Login failed' });
  }
});

// Current User Profile + Balance
apiRouter.get('/me', authMiddleware, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id, username, email, coin_balance, referral_code, referred_by, created_at
       FROM users WHERE id = $1`,
      [req.user.id]
    );
    if (result.rows.length === 0) return res.status(404).json({ error: 'User not found' });
    return res.json(result.rows[0]);
  } catch {
    return res.status(500).json({ error: 'Failed to load profile' });
  }
});

// List Active PTC Ads
apiRouter.get('/ptc/ads', authMiddleware, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id, title, target_url, duration_seconds, reward_coins
       FROM ptc_ads WHERE is_active = TRUE ORDER BY id DESC`
    );
    return res.json(result.rows);
  } catch {
    return res.status(500).json({ error: 'Failed to load ads' });
  }
});

// Start PTC Ad View
apiRouter.post('/ptc/:adId/start', authMiddleware, async (req, res) => {
  const adId = parseId(req.params.adId);
  if (!adId) return res.status(400).json({ error: 'Invalid adId' });

  try {
    const adRes = await pool.query(
      'SELECT id, duration_seconds FROM ptc_ads WHERE id = $1 AND is_active = TRUE',
      [adId]
    );
    if (adRes.rows.length === 0) return res.status(404).json({ error: 'Ad not found' });

    const logRes = await pool.query(
      `INSERT INTO ptc_logs (user_id, ad_id, status)
       VALUES ($1, $2, 'started')
       RETURNING id, started_at`,
      [req.user.id, adId]
    );
    return res.json({
      log_id: logRes.rows[0].id,
      duration_seconds: adRes.rows[0].duration_seconds
    });
  } catch {
    return res.status(500).json({ error: 'Failed to start ad' });
  }
});

// Complete PTC Ad + Referral Commission
apiRouter.post('/ptc/:logId/complete', authMiddleware, async (req, res) => {
  const logId = parseId(req.params.logId);
  if (!logId) return res.status(400).json({ error: 'Invalid logId' });

  const client = await pool.connect();
  try {
    await client.query('BEGIN');

    const logRes = await client.query(
      `SELECT l.id, l.user_id, l.started_at, l.status, a.duration_seconds, a.reward_coins
       FROM ptc_logs l
       JOIN ptc_ads a ON a.id = l.ad_id
       WHERE l.id = $1 AND l.user_id = $2 FOR UPDATE`,
      [logId, req.user.id]
    );

    if (logRes.rows.length === 0) {
      await client.query('ROLLBACK');
      return res.status(404).json({ error: 'PTC session not found' });
    }

    const row = logRes.rows[0];
    if (row.status === 'completed') {
      await client.query('ROLLBACK');
      return res.status(409).json({ error: 'Already claimed' });
    }

    const elapsedSec = (Date.now() - new Date(row.started_at).getTime()) / 1000;
    if (elapsedSec < Number(row.duration_seconds)) {
      await client.query('ROLLBACK');
      return res.status(400).json({ error: 'Timer not finished yet' });
    }

    const reward = Number(row.reward_coins);

    await client.query(
      `UPDATE ptc_logs SET status = 'completed', completed_at = NOW() WHERE id = $1`,
      [logId]
    );

    const userRes = await client.query(
      `UPDATE users SET coin_balance = coin_balance + $1
       WHERE id = $2 AND is_banned = FALSE
       RETURNING referred_by, coin_balance`,
      [reward, req.user.id]
    );

    if (userRes.rows.length === 0) {
      await client.query('ROLLBACK');
      return res.status(403).json({ error: 'Account suspended or not found' });
    }

    const referrerId = userRes.rows[0].referred_by;
    if (referrerId && referrerId !== req.user.id && REFERRAL_COMMISSION_RATE > 0) {
      const commission = Number((reward * REFERRAL_COMMISSION_RATE).toFixed(2));
      if (commission > 0) {
        await client.query(
          `UPDATE users SET coin_balance = coin_balance + $1
           WHERE id = $2 AND is_banned = FALSE`,
          [commission, referrerId]
        );
      }
    }

    await client.query('COMMIT');
    return res.json({ reward_coins: reward, balance: userRes.rows[0].coin_balance });
  } catch {
    await client.query('ROLLBACK');
    return res.status(500).json({ error: 'Failed to claim reward' });
  } finally {
    client.release();
  }
});

// Offerwall Postback (CPX-style idempotent callback)
apiRouter.get('/postback/cpx', async (req, res) => {
  const { user_id, trans_id, amount_coins, hash } = req.query || {};
  const userId = parseId(user_id);
  const reward = Number(amount_coins);

  if (!userId || !trans_id || !Number.isFinite(reward) || reward <= 0) {
    return res.status(400).send('Invalid params');
  }

  if (CPX_SECURE_HASH) {
    if (!hash) return res.status(403).send('Missing hash');
    const expected = crypto
      .createHash('md5')
      .update(`${String(trans_id)}-${CPX_SECURE_HASH}`)
      .digest('hex');
    const actual = String(hash).toLowerCase();
    if (actual.length !== expected.length || !crypto.timingSafeEqual(Buffer.from(actual), Buffer.from(expected))) {
      return res.status(403).send('Invalid hash');
    }
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');

    const txRes = await client.query(
      `INSERT INTO offer_transactions (user_id, provider, tx_id, reward_coins)
       VALUES ($1, 'cpx', $2, $3)
       ON CONFLICT (provider, tx_id) DO NOTHING
       RETURNING id`,
      [userId, String(trans_id), reward]
    );

    if (txRes.rows.length === 0) {
      await client.query('ROLLBACK');
      return res.status(200).send('DUPLICATE_OK');
    }

    const userRes = await client.query(
      `UPDATE users SET coin_balance = coin_balance + $1
       WHERE id = $2 AND is_banned = FALSE
       RETURNING referred_by`,
      [reward, userId]
    );

    if (userRes.rows.length === 0) {
      await client.query('ROLLBACK');
      return res.status(404).send('User not found');
    }

    const referrerId = userRes.rows[0].referred_by;
    if (referrerId && referrerId !== userId && REFERRAL_COMMISSION_RATE > 0) {
      const commission = Number((reward * REFERRAL_COMMISSION_RATE).toFixed(2));
      if (commission > 0) {
        await client.query(
          `UPDATE users SET coin_balance = coin_balance + $1
           WHERE id = $2 AND is_banned = FALSE`,
          [commission, referrerId]
        );
      }
    }

    await client.query('COMMIT');
    return res.status(200).send('OK');
  } catch {
    await client.query('ROLLBACK');
    return res.status(500).send('ERROR');
  } finally {
    client.release();
  }
});

// Withdrawal Request (Atomic balance deduction)
apiRouter.post('/withdrawals', authMiddleware, async (req, res) => {
  const { amount_coins, method, account_details } = req.body || {};
  const amount = Number(amount_coins);

  if (!Number.isFinite(amount) || amount < MIN_WITHDRAW_COINS || !method || !account_details) {
    return res.status(400).json({
      error: `Minimum withdrawal is ${MIN_WITHDRAW_COINS} coins, and method/account_details are required`
    });
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');

    const deductRes = await client.query(
      `UPDATE users
       SET coin_balance = coin_balance - $1
       WHERE id = $2 AND is_banned = FALSE AND coin_balance >= $1
       RETURNING coin_balance`,
      [amount, req.user.id]
    );

    if (deductRes.rows.length === 0) {
      await client.query('ROLLBACK');
      return res.status(400).json({ error: 'Insufficient balance or account restricted' });
    }

    const wRes = await client.query(
      `INSERT INTO withdrawals (user_id, amount_coins, method, account_details, status)
       VALUES ($1, $2, $3, $4, 'pending')
       RETURNING id, amount_coins, method, status, created_at`,
      [req.user.id, amount, String(method).trim(), String(account_details).trim()]
    );

    await client.query('COMMIT');
    return res.status(201).json({
      withdrawal: wRes.rows[0],
      remaining_balance: deductRes.rows[0].coin_balance
    });
  } catch {
    await client.query('ROLLBACK');
    return res.status(500).json({ error: 'Withdrawal request failed' });
  } finally {
    client.release();
  }
});

app.use('/api', apiRouter);

// ================= SERVER START & SHUTDOWN =================
let server;

async function start() {
  const client = await pool.connect();
  try {
    await client.query('SELECT 1');
    await ensureSchemaAndSeed(client);
    console.log('PostgreSQL connected & PTC tables/seed ready.');
  } finally {
    client.release();
  }

  server = app.listen(PORT, '0.0.0.0', () => {
    console.log(`Server listening on port ${PORT}`);
  });
}

start().catch((err) => {
  console.error('Failed to start server:', err.message);
  process.exit(1);
});

function shutdown(signal) {
  console.log(`Received ${signal}, closing server...`);
  if (server) {
    server.close(async () => {
      await pool.end();
      process.exit(0);
    });
  } else {
    process.exit(0);
  }
}

process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));
