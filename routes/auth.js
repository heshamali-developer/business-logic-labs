// ============================================================
// Auth Routes — Register / Login / Profile
// ============================================================

const express = require('express');
const router = express.Router();
const { db, findUserByUsername, createUser, safeUser } = require('../db');
const { signToken, requireAuth } = require('../middleware/auth');
const { rateLimiter } = require('../middleware/rateLimiter');

// POST /api/auth/register
router.post('/register', rateLimiter(10, 60000), (req, res) => {
  const { username, password, email, referralCode } = req.body;

  if (!username || !password || !email) {
    return res.status(400).json({ error: 'username, password, and email are required' });
  }

  if (findUserByUsername(username)) {
    return res.status(409).json({ error: 'Username already taken' });
  }

  const user = createUser(username, password, email);

  // Give signup bonus
  user.wallet = 20.00;
  user.signupBonusClaimed = true;

  // VULNERABILITY (Level 9): Referral code is just the referrer's username
  // No validation that the referral code owner is a different person
  // An attacker can register multiple accounts and refer themselves
  if (referralCode) {
    const referrer = findUserByUsername(referralCode);
    if (referrer) {
      referrer.wallet += 15.00;  // referrer bonus
      user.wallet += 10.00;      // new user referral bonus
    }
  }

  const token = signToken({ userId: user.id, username: user.username, role: user.role });

  res.json({
    message: 'Account created successfully',
    token,
    user: safeUser(user),
  });
});

// POST /api/auth/login
router.post('/login', rateLimiter(5, 60000), (req, res) => {
  const { username, password } = req.body;

  const user = findUserByUsername(username);
  if (!user || user.password !== password) {
    return res.status(401).json({ error: 'Invalid credentials' });
  }

  const token = signToken({ userId: user.id, username: user.username, role: user.role });

  res.json({
    message: 'Login successful',
    token,
    user: safeUser(user),
  });
});

// GET /api/auth/profile
router.get('/profile', requireAuth, (req, res) => {
  const user = db.users.find(u => u.id === req.user.userId);
  if (!user) return res.status(404).json({ error: 'User not found' });

  res.json({ user: safeUser(user) });
});

// GET /api/auth/users (for lab dashboard — lists usernames only)
router.get('/users', (req, res) => {
  res.json({
    users: db.users.map(u => ({ id: u.id, username: u.username, role: u.role }))
  });
});

module.exports = router;
