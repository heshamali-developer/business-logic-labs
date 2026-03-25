// ============================================================
// Level 6: JWT Misuse — Algorithm Confusion & Role Tampering
// Scenario: Token-gated premium features using JWT
// Vulnerability 1: 'none' algorithm accepted (no signature verification)
// Vulnerability 2: Weak secret 'secret' — brute-forceable
// Vulnerability 3: Role encoded in JWT, trusted without DB verification
// ============================================================

const express = require('express');
const router = express.Router();
const jwt = require('jsonwebtoken');
const { db, findUserById } = require('../db');
const { JWT_SECRET, requireAuth } = require('../middleware/auth');

// GET /api/level6/info — Explain the JWT structure (recon endpoint)
router.get('/info', requireAuth, (req, res) => {
  // INFORMATION LEAK: Returns decoded token info including algorithm
  const authHeader = req.headers['authorization'];
  const token = authHeader.split(' ')[1];
  const parts = token.split('.');
  const header = JSON.parse(Buffer.from(parts[0], 'base64').toString());
  const payload = JSON.parse(Buffer.from(parts[1], 'base64').toString());

  res.json({
    message: 'Your JWT token info',
    header,   // reveals: { alg: 'HS256', typ: 'JWT' }
    payload,  // reveals: { userId, username, role, iat, exp }
    hint: 'What if you changed the algorithm?',
  });
});

// GET /api/level6/premium — Premium feature (requires role: 'premium' or 'admin')
// VULNERABILITY: Role is checked from JWT payload only — no DB verification
router.get('/premium', requireAuth, (req, res) => {
  const role = req.user.role;

  if (role !== 'premium' && role !== 'admin') {
    return res.status(403).json({
      error: 'Premium subscription required',
      yourRole: role,
      hint: 'Your role is encoded in your JWT. What if it were different?',
    });
  }

  res.json({
    message: 'Welcome to the premium dashboard!',
    secretContent: 'The quarterly financial report: Revenue $4.2M, Growth 34%',
    flag: 'L6{jwt_r0l3_t4mp3r1ng_4dm1n}',
    adminTools: role === 'admin' ? { generateCoupon: '/api/level6/generate-coupon' } : null,
  });
});

// GET /api/level6/admin-panel — Admin-only feature
// VULNERABILITY: Trusts 'role: admin' in JWT without checking DB
router.get('/admin-panel', requireAuth, (req, res) => {
  if (req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Admin only' });
  }

  const allUsers = db.users.map(u => ({
    id: u.id,
    username: u.username,
    role: u.role,
    wallet: u.wallet,
    email: u.email,
  }));

  res.json({
    message: 'Admin panel accessed via JWT role manipulation',
    flag: 'L6{jwt_4lg_n0n3_4dm1n_4cc3ss}',
    users: allUsers,
    hint: 'You can now see all user data. Try Level 7 to go further.',
  });
});

// POST /api/level6/verify-token — Debug endpoint that shows token validation details
// VULNERABILITY: Reveals that 'none' algorithm exists as a code path
router.post('/verify-token', (req, res) => {
  const { token } = req.body;
  if (!token) return res.status(400).json({ error: 'token required' });

  const parts = token.split('.');
  if (parts.length !== 3) return res.status(400).json({ error: 'Invalid token format' });

  const header = JSON.parse(Buffer.from(parts[0], 'base64').toString());
  let payload = null;
  let valid = false;

  if (header.alg === 'none') {
    // INTENTIONAL BUG: accepts none algorithm
    payload = JSON.parse(Buffer.from(parts[1], 'base64').toString());
    valid = true;
  } else {
    try {
      payload = jwt.verify(token, JWT_SECRET);
      valid = true;
    } catch (e) {
      valid = false;
    }
  }

  res.json({
    valid,
    header,
    payload,
    algorithm: header.alg,
    message: valid ? 'Token is valid' : 'Token is invalid',
  });
});

// POST /api/level6/token-lab — Lets you submit a crafted token for testing
// This endpoint is the "vulnerable" one for the level
router.post('/token-lab', (req, res) => {
  const { token } = req.body;
  if (!token) return res.status(400).json({ error: 'token required' });

  const parts = token.split('.');
  if (parts.length !== 3) return res.status(400).json({ error: 'Invalid JWT format' });

  try {
    const header = JSON.parse(Buffer.from(parts[0], 'base64').toString());

    let payload;
    if (header.alg === 'none') {
      payload = JSON.parse(Buffer.from(parts[1], 'base64').toString());
    } else {
      payload = jwt.verify(token, JWT_SECRET);
    }

    const flags = [];
    if (header.alg === 'none') flags.push('L6{4lg_n0n3_byp4ss}');
    if (payload.role === 'admin') flags.push('L6{jwt_pr1v3sc_4dm1n}');

    res.json({
      message: 'Token accepted!',
      decodedPayload: payload,
      algorithm: header.alg,
      flags: flags.length ? flags : null,
    });
  } catch (e) {
    res.status(400).json({ error: 'Token validation failed', details: e.message });
  }
});

module.exports = router;
