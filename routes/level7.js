// ============================================================
// Level 7: Admin Panel — Horizontal → Vertical Privilege Escalation
// Scenario: User management panel with IDOR and weak admin checks
// Vulnerability 1: IDOR — access any user's data by changing ID
// Vulnerability 2: Admin role is JWT-based (forgeable from Level 6)
// Vulnerability 3: Password reset for any user without email confirmation
// Vulnerability 4: Admin can generate coupons — chained with Level 2
// ============================================================

const express = require('express');
const router = express.Router();
const { v4: uuidv4 } = require('uuid');
const { db, findUserById, safeUser } = require('../db');
const { requireAuth, requireAdmin } = require('../middleware/auth');

// ─── User-Level Endpoints (Authenticated) ────────────────────

// GET /api/level7/user/:id — View user profile
// VULNERABILITY: No check that req.user.userId === req.params.id (IDOR)
router.get('/user/:id', requireAuth, (req, res) => {
  const target = findUserById(req.params.id);
  if (!target) return res.status(404).json({ error: 'User not found' });

  // INTENTIONAL BUG: Should check req.user.userId === req.params.id
  // But it doesn't — any authenticated user can view any profile
  const isOwnProfile = req.user.userId === req.params.id;

  res.json({
    user: safeUser(target),
    flag: !isOwnProfile ? 'L7{h0r1z0nt4l_1d0r_us3r_d4t4}' : null,
  });
});

// GET /api/level7/user/:id/orders — View user's orders
// VULNERABILITY: Same IDOR — any user can view any user's orders
router.get('/user/:id/orders', requireAuth, (req, res) => {
  const orders = db.orders.filter(o => o.userId === req.params.id);
  const isOwn = req.user.userId === req.params.id;

  res.json({
    orders,
    flag: !isOwn ? 'L7{1d0r_0rd3r_h1st0ry_l34k}' : null,
  });
});

// POST /api/level7/user/:id/reset-password — Reset password (no email required)
// VULNERABILITY: Resets any user's password if you know their ID
router.post('/user/:id/reset-password', requireAuth, (req, res) => {
  const { new_password } = req.body;
  if (!new_password) return res.status(400).json({ error: 'new_password required' });

  const target = findUserById(req.params.id);
  if (!target) return res.status(404).json({ error: 'User not found' });

  const isOwn = req.user.userId === req.params.id;

  // INTENTIONAL BUG: No verification step — just resets password
  target.password = new_password;

  res.json({
    message: 'Password reset successful',
    username: target.username,
    flag: !isOwn ? 'L7{4cc0unt_t4k30v3r_v14_1d0r}' : null,
  });
});

// ─── Admin Endpoints (Require admin role in JWT) ─────────────

// GET /api/level7/admin/users — List all users with sensitive data
router.get('/admin/users', requireAdmin, (req, res) => {
  res.json({
    users: db.users.map(u => ({
      id: u.id,
      username: u.username,
      email: u.email,
      role: u.role,
      wallet: u.wallet,
      password: u.password,  // INTENTIONAL: admin endpoint leaks passwords
    })),
    flag: 'L7{4dm1n_p4n3l_u53r_dump}',
  });
});

// GET /api/level7/admin/orders — View all orders
router.get('/admin/orders', requireAdmin, (req, res) => {
  res.json({ orders: db.orders });
});

// POST /api/level7/admin/adjust-balance — Adjust any user's wallet
router.post('/admin/adjust-balance', requireAdmin, (req, res) => {
  const { user_id, amount } = req.body;
  const target = findUserById(user_id);
  if (!target) return res.status(404).json({ error: 'User not found' });

  const delta = parseFloat(amount);
  target.wallet += delta;

  res.json({
    message: `Balance adjusted by ${delta}`,
    userId: user_id,
    newBalance: target.wallet,
    flag: 'L7{4dm1n_w4ll3t_m4n1pul4t10n}',
  });
});

// POST /api/level7/admin/generate-coupon — Generate a new coupon
// This is the bridge to Level 2 and Level 10
router.post('/admin/generate-coupon', requireAdmin, (req, res) => {
  const { code, discount, type } = req.body;

  if (!code || !discount || !type) {
    return res.status(400).json({ error: 'code, discount, type required' });
  }

  if (!['percent', 'flat'].includes(type)) {
    return res.status(400).json({ error: "type must be 'percent' or 'flat'" });
  }

  // Check uniqueness
  if (db.coupons.find(c => c.code === code.toUpperCase())) {
    return res.status(409).json({ error: 'Coupon code already exists' });
  }

  const coupon = {
    code: code.toUpperCase(),
    discount: parseFloat(discount),
    type,
    usedBy: [],
    maxUses: 9999,
    role: 'user',
    generatedBy: req.user.userId,
  };

  db.coupons.push(coupon);

  res.json({
    message: 'Coupon created',
    coupon,
    flag: 'L7{4dm1n_c0up0n_g3n3r4t0r}',
    chainHint: 'Use this coupon in Level 2 or Level 10 for maximum impact',
  });
});

// POST /api/level7/admin/promote — Promote a user to admin
// VULNERABILITY: Any JWT-admin can promote anyone, including themselves
router.post('/admin/promote', requireAdmin, (req, res) => {
  const { user_id } = req.body;
  const target = findUserById(user_id);
  if (!target) return res.status(404).json({ error: 'User not found' });

  target.role = 'admin';

  res.json({
    message: `${target.username} promoted to admin`,
    flag: 'L7{v3rt1c4l_pr1v3sc_us3r_t0_4dm1n}',
  });
});

// GET /api/level7/admin/flag — Final admin flag
router.get('/admin/flag', requireAdmin, (req, res) => {
  res.json({
    flag: 'L7{c0mpl3t3_4dm1n_0wn3rsh1p}',
    message: 'You have full admin access. Chain this with other levels.',
    nextChain: 'Level 10 uses this access as part of a full exploit chain',
  });
});

module.exports = router;
