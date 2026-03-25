// ============================================================
// Level 9: Weak Rate Limiting + Automation Abuse
// Scenario: Flash sale / limited voucher system with rate limiting
// Vulnerability 1: Rate limit based on X-Forwarded-For (spoofable)
// Vulnerability 2: Self-referral chain (register N accounts, refer each)
// Vulnerability 3: Flash sale vouchers can be bulk-claimed via automation
// ============================================================

const express = require('express');
const router = express.Router();
const { v4: uuidv4 } = require('uuid');
const { db, findUserById, findUserByUsername, createUser } = require('../db');
const { signToken, requireAuth } = require('../middleware/auth');
const { getClientIP } = require('../middleware/rateLimiter');

// Flash sale voucher pool
const flashVouchers = [];
let voucherSeed = 0;

function generateVouchers(count) {
  for (let i = 0; i < count; i++) {
    flashVouchers.push({
      id: uuidv4(),
      code: `FLASH-${String(++voucherSeed).padStart(4, '0')}`,
      value: 25.00,
      claimed: false,
      claimedBy: null,
    });
  }
}

// Seed 50 vouchers
generateVouchers(50);

// Track per-IP voucher claim attempts
const claimAttempts = {};

// GET /api/level9/vouchers — List unclaimed vouchers (for visibility)
router.get('/vouchers', (req, res) => {
  const unclaimed = flashVouchers.filter(v => !v.claimed);
  res.json({
    total: flashVouchers.length,
    unclaimed: unclaimed.length,
    vouchers: unclaimed.slice(0, 5).map(v => ({ code: v.code, value: v.value })),
    hint: 'Only 1 voucher per IP per hour... or is it?',
  });
});

// POST /api/level9/claim-voucher — Claim a flash sale voucher
// VULNERABILITY: Rate limit keyed on X-Forwarded-For (attacker-controlled)
router.post('/claim-voucher', requireAuth, (req, res) => {
  const ip = getClientIP(req);  // Spoofable via X-Forwarded-For
  const now = Date.now();

  // Rate limit: 1 claim per IP per hour
  if (!claimAttempts[ip] || now > claimAttempts[ip].resetAt) {
    claimAttempts[ip] = { count: 0, resetAt: now + 3600000 };
  }

  claimAttempts[ip].count++;
  if (claimAttempts[ip].count > 1) {
    return res.status(429).json({
      error: 'Rate limit: 1 voucher claim per IP per hour',
      trackedIP: ip,   // INFORMATION LEAK: shows which IP is being tracked
      hint: 'What if you could control which IP is tracked?',
    });
  }

  const user = findUserById(req.user.userId);
  const voucher = flashVouchers.find(v => !v.claimed);
  if (!voucher) return res.status(410).json({ error: 'No vouchers remaining' });

  voucher.claimed = true;
  voucher.claimedBy = user.id;
  user.wallet += voucher.value;

  db.walletTransactions.push({
    id: uuidv4(),
    userId: user.id,
    type: 'voucher_claim',
    amount: voucher.value,
    voucherCode: voucher.code,
    claimedFromIP: ip,
    createdAt: new Date().toISOString(),
  });

  const userClaims = db.walletTransactions.filter(
    t => t.userId === user.id && t.type === 'voucher_claim'
  );

  res.json({
    message: 'Voucher claimed!',
    voucher: { code: voucher.code, value: voucher.value },
    walletBalance: user.wallet,
    trackedIP: ip,
    flag: userClaims.length > 1 ? 'L9{r4t3_l1m1t_byp4ss_1p_sp00f}' : null,
  });
});

// POST /api/level9/register-chain — Quick register + auto-claim for testing
// VULNERABILITY: Registration has weak rate limit — bypassed same way
router.post('/register-chain', (req, res) => {
  const { username, email } = req.body;
  const ip = getClientIP(req);

  if (!username || !email) {
    return res.status(400).json({ error: 'username and email required' });
  }

  if (findUserByUsername(username)) {
    return res.status(409).json({ error: 'Username taken' });
  }

  // VULNERABILITY: Rate limit on registration also uses spoofable X-Forwarded-For
  const password = 'auto-generated-' + uuidv4().slice(0, 8);
  const user = createUser(username, password, email);
  user.wallet = 20.00;  // Signup bonus

  const token = signToken({ userId: user.id, username: user.username, role: user.role });

  res.json({
    message: 'Account registered',
    user: { id: user.id, username, wallet: user.wallet },
    token,
    registrationIP: ip,
  });
});

// GET /api/level9/leaderboard — Shows top claimers (reveals automation success)
router.get('/leaderboard', (req, res) => {
  const tally = {};
  db.walletTransactions
    .filter(t => t.type === 'voucher_claim')
    .forEach(t => {
      tally[t.userId] = (tally[t.userId] || 0) + 1;
    });

  const board = Object.entries(tally)
    .map(([userId, count]) => {
      const user = db.users.find(u => u.id === userId);
      return { username: user ? user.username : 'deleted', claimsAcrossAccounts: count };
    })
    .sort((a, b) => b.claimsAcrossAccounts - a.claimsAcrossAccounts);

  res.json({
    leaderboard: board,
    flag: board[0] && board[0].claimsAcrossAccounts >= 5
      ? 'L9{4ut0m4t10n_4bus3_bulk_cl41m}' : null,
  });
});

// GET /api/level9/instructions
router.get('/instructions', (req, res) => {
  res.json({
    level: 9,
    objectives: [
      '1. Bypass rate limiting to claim multiple vouchers',
      '2. Register multiple accounts and chain referrals',
      '3. Automate bulk voucher claiming',
    ],
    rateLimitBypass: {
      method: 'Spoof X-Forwarded-For header',
      example: 'X-Forwarded-For: 1.2.3.4',
      note: 'Change this value per request to appear as a different IP',
    },
    pythonScript: `
import requests

BASE = "http://localhost:3000"
TOKEN = "YOUR_JWT"

for i in range(50):
    headers = {
        "Authorization": f"Bearer {TOKEN}",
        "X-Forwarded-For": f"10.0.0.{i}"  # Different IP each time
    }
    r = requests.post(f"{BASE}/api/level9/claim-voucher", headers=headers)
    print(f"Attempt {i}: {r.json()}")
    `,
  });
});

module.exports = router;
