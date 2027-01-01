require('dotenv').config();
const express = require('express');
const mysql = require('mysql2/promise');

const app = express();
app.use(express.json());

const PORT = Number(process.env.PORT || 3000);
const JWT_SECRET = process.env.JWT_SECRET;
const CPX_SECURE_HASH = process.env.CPX_SECURE_HASH;

if (!JWT_SECRET) {
  console.error('FATAL: JWT_SECRET is missing in environment variables.');
  process.exit(1);
}

const COINS_PER_USD = Number(process.env.COINS_PER_USD || 1000);
const MIN_WITHDRAW_COINS = Number(process.env.MIN_WITHDRAW_COINS || 1000);
const REF_RATE = Number(process.env.REFERRAL_COMMISSION_RATE || 0.05);

const sslConfig =
  process.env.DB_SSL === 'false'
    ? undefined
    : {
        rejectUnauthorized: process.env.DB_SSL_REJECT_UNAUTHORIZED !== 'false',
        ...(process.env.DB_CA_CERT ? { ca: process.env.DB_CA_CERT } : {})
      };

const pool = mysql.createPool({
  host: process.env.DB_HOST,
  port: Number(process.env.DB_PORT || 3306),
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  database: process.env.DB_NAME,
  waitForConnections: true,
  connectionLimit: 10,
  ssl: sslConfig
});

app.get('/health', async (req, res) => {
  try {
    await pool.query('SELECT 1');
    res.status(200).json({ ok: true, db: 'up' });
  } catch (err) {
    res.status(500).json({ ok: false, db: 'down' });
  }
});

// TODO: Mount your auth, ptc, offerwall postback (CPX), and withdrawal routes here.
// Reminder:
// 1) Never expose CPX_SECURE_HASH or JWT_SECRET in responses.
// 2) Wrap coin deduction + withdrawal request in a DB transaction with atomic balance check.
// 3) Enforce UNIQUE on offer_transactions.tx_id for idempotency.

let server;

async function start() {
  const conn = await pool.getConnection();
  try {
    await conn.ping();
    console.log('MySQL connected successfully.');
  } finally {
    conn.release();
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
