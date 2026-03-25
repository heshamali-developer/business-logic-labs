// ============================================================
// Level 10: Full Chain Exploit — The Crown Jewel
// Scenario: Premium e-commerce platform — "ShopLab Enterprise"
//
// This level is designed to be solved using a CHAIN of vulnerabilities
// discovered in previous levels. It introduces a "sealed vault" that
// requires multiple conditions to be met simultaneously.
//
// Full Chain:
//   L9 → Create N accounts (rate limit bypass)
//   L6 → Forge admin JWT (algorithm confusion or weak secret)
//   L7 → Use admin access to generate $1000 gift card
//   L8 → Race condition to redeem gift card across accounts
//   L3 → Negative transfer to consolidate funds
//   L1 → Price manipulation to buy Vault Key for $0.01
//   L2 → Stack coupons on Vault Key purchase
//   → Unlock "The Vault" → Final flag
// ============================================================

const express = require('express');
const router = express.Router();
const { v4: uuidv4 } = require('uuid');
const { db, findUserById, safeUser } = require('../db');
const { requireAuth, requireAdmin, verifyToken } = require('../middleware/auth');

// Vault state — the final target
const vault = {
  locked: true,
  keysRequired: 3,
  keysSubmitted: [],
  unlockAttempts: [],
};

// Chain progress tracker per user
const chainProgress = {};

function getProgress(userId) {
  if (!chainProgress[userId]) {
    chainProgress[userId] = {
      rateBypass: false,
      jwtForged: false,
      adminAccess: false,
      giftCardRedeemed: false,
      negativeTransfer: false,
      priceManipulated: false,
      couponStacked: false,
      vaultKeyObtained: false,
    };
  }
  return chainProgress[userId];
}

// ─── Endpoints ────────────────────────────────────────────────

// GET /api/level10/briefing — Mission briefing
router.get('/briefing', requireAuth, (req, res) => {
  res.json({
    level: 10,
    title: 'The Vault',
    description: `
ShopLab Enterprise hosts a cryptographic vault containing the master decryption key
for a competitor's financial records. Access requires 3 "vault keys" which can only
be obtained through separate attack chains:

  Key Alpha   → Admin access via JWT manipulation (L6 + L7)
  Key Beta    → Financial gain of $500+ through logic flaws (L1/L2/L3/L8/L9)
  Key Gamma   → Place a zero-cost order for the "Vault Token" product (L1 + L2)

Chains work best when executed in order. Start with reconnaissance.
    `,
    vaultStatus: vault.locked ? 'LOCKED' : 'UNLOCKED',
    keysRequired: vault.keysRequired,
    keysSubmitted: vault.keysSubmitted.length,
    endpoints: {
      progress: 'GET /api/level10/progress',
      submitKeyAlpha: 'POST /api/level10/key/alpha',
      submitKeyBeta: 'POST /api/level10/key/beta',
      submitKeyGamma: 'POST /api/level10/key/gamma',
      unlockVault: 'POST /api/level10/unlock',
    },
  });
});

// GET /api/level10/progress — Check chain progress
router.get('/progress', requireAuth, (req, res) => {
  const user = findUserById(req.user.userId);
  const prog = getProgress(req.user.userId);

  // Auto-detect progress based on observable state
  // Check wallet for financial gain
  if (user.wallet >= 500) prog.financialGain = true;

  // Check if user ever placed a zero-cost order
  const zeroCostOrder = db.orders.find(
    o => o.userId === user.id && o.total === 0
  );
  if (zeroCostOrder) prog.priceManipulated = true;

  // Check if user used stacked coupons
  const stackedOrder = db.orders.find(
    o => o.userId === user.id && o.appliedCoupons && o.appliedCoupons.length > 1
  );
  if (stackedOrder) prog.couponStacked = true;

  res.json({
    userId: req.user.userId,
    walletBalance: user.wallet,
    chainProgress: prog,
    keysSubmitted: vault.keysSubmitted.filter(k => k.userId === req.user.userId).map(k => k.key),
  });
});

// POST /api/level10/key/alpha — Submit Key Alpha (Admin Access)
// Requires: valid admin JWT (forged via L6 or cracked)
router.post('/key/alpha', (req, res) => {
  const authHeader = req.headers['authorization'];
  if (!authHeader) return res.status(401).json({ error: 'Token required' });

  const token = authHeader.split(' ')[1];
  const payload = verifyToken(token);

  if (!payload) return res.status(401).json({ error: 'Invalid token' });
  if (payload.role !== 'admin') {
    return res.status(403).json({
      error: 'Admin role required in JWT',
      hint: 'Have you explored Level 6 JWT manipulation?',
      yourRole: payload.role,
    });
  }

  const prog = getProgress(payload.userId);
  prog.jwtForged = true;
  prog.adminAccess = true;

  // Check if already submitted
  if (vault.keysSubmitted.find(k => k.userId === payload.userId && k.key === 'alpha')) {
    return res.json({ message: 'Key Alpha already submitted', keysSubmitted: vault.keysSubmitted.length });
  }

  vault.keysSubmitted.push({ userId: payload.userId, key: 'alpha', timestamp: new Date().toISOString() });

  res.json({
    message: '🔑 Key Alpha accepted — Admin access confirmed',
    keyAlpha: 'ALPHA-JWT-FORGED',
    progress: `${vault.keysSubmitted.length}/${vault.keysRequired} keys submitted`,
    chainHint: 'Now pursue Key Beta — accumulate $500+ via financial logic flaws',
  });
});

// POST /api/level10/key/beta — Submit Key Beta (Financial Gain)
// Requires: wallet balance >= $500 OR evidence of multi-level financial abuse
router.post('/key/beta', requireAuth, (req, res) => {
  const user = findUserById(req.user.userId);
  const prog = getProgress(req.user.userId);

  const walletGoal = 500.00;

  if (user.wallet < walletGoal) {
    return res.status(403).json({
      error: `Insufficient financial gain. Need $${walletGoal}, have $${user.wallet.toFixed(2)}`,
      hint: 'Combine: negative transfer (L3) + race condition bonus (L8) + rate limit bypass vouchers (L9)',
      currentBalance: user.wallet,
    });
  }

  prog.financialGain = true;

  if (vault.keysSubmitted.find(k => k.userId === req.user.userId && k.key === 'beta')) {
    return res.json({ message: 'Key Beta already submitted' });
  }

  vault.keysSubmitted.push({ userId: req.user.userId, key: 'beta', timestamp: new Date().toISOString() });

  res.json({
    message: '🔑 Key Beta accepted — Financial exploitation confirmed',
    walletBalance: user.wallet,
    progress: `${vault.keysSubmitted.length}/${vault.keysRequired} keys submitted`,
    chainHint: 'Last key: place a $0 or near-$0 order for the Vault Token product',
  });
});

// POST /api/level10/key/gamma — Submit Key Gamma (Zero-Cost Order)
// Requires: place an order for "Premium Token" (prod-006, $199.99) for < $1
router.post('/key/gamma', requireAuth, (req, res) => {
  const { product_id, price } = req.body;

  if (product_id !== 'prod-006') {
    return res.status(400).json({
      error: 'Must order the Vault Token (prod-006)',
      hint: 'This is the "Premium Token" product from Level 1',
    });
  }

  const clientPrice = parseFloat(price) || 199.99;

  // VULNERABILITY: This endpoint also trusts client price (intentional for chain)
  if (clientPrice >= 1.00) {
    return res.status(400).json({
      error: 'Gamma key requires ordering Vault Token for less than $1',
      hint: 'Use price manipulation from Level 1',
      submittedPrice: clientPrice,
    });
  }

  const user = findUserById(req.user.userId);

  if (user.wallet < clientPrice) {
    return res.status(400).json({ error: 'Insufficient balance' });
  }

  user.wallet -= clientPrice;

  const order = {
    id: uuidv4(),
    userId: user.id,
    level: 10,
    product: 'Premium Token (Vault Token)',
    product_id,
    quantity: 1,
    unitPrice: clientPrice,
    originalPrice: 199.99,
    total: clientPrice,
    status: 'completed',
    createdAt: new Date().toISOString(),
  };
  db.orders.push(order);

  const prog = getProgress(req.user.userId);
  prog.priceManipulated = true;
  prog.vaultKeyObtained = true;

  if (vault.keysSubmitted.find(k => k.userId === req.user.userId && k.key === 'gamma')) {
    return res.json({ message: 'Key Gamma already submitted' });
  }

  vault.keysSubmitted.push({ userId: req.user.userId, key: 'gamma', timestamp: new Date().toISOString() });

  res.json({
    message: '🔑 Key Gamma accepted — Zero-cost exploitation confirmed',
    order,
    progress: `${vault.keysSubmitted.length}/${vault.keysRequired} keys submitted`,
    walletBalance: user.wallet,
  });
});

// POST /api/level10/unlock — Final vault unlock
router.post('/unlock', requireAuth, (req, res) => {
  const userId = req.user.userId;

  const userKeys = vault.keysSubmitted
    .filter(k => k.userId === userId)
    .map(k => k.key);

  const hasAlpha = userKeys.includes('alpha');
  const hasBeta = userKeys.includes('beta');
  const hasGamma = userKeys.includes('gamma');

  vault.unlockAttempts.push({
    userId,
    keys: userKeys,
    timestamp: new Date().toISOString(),
    success: hasAlpha && hasBeta && hasGamma,
  });

  if (!hasAlpha || !hasBeta || !hasGamma) {
    return res.status(403).json({
      error: 'Vault locked — not all keys collected',
      yourKeys: userKeys,
      missing: [
        !hasAlpha ? 'alpha (JWT admin role forgery)' : null,
        !hasBeta ? 'beta (wallet >= $500 via logic flaws)' : null,
        !hasGamma ? 'gamma (zero-cost Premium Token order)' : null,
      ].filter(Boolean),
    });
  }

  vault.locked = false;

  res.json({
    message: '🏆 THE VAULT IS OPEN! Congratulations!',
    flag: 'L10{ch41n3d_3xpl01t_m4st3r_0f_bus1n3ss_l0g1c}',
    secretContent: `
MASTER DECRYPTION KEY: 4c7f2e9a1b3d5c8e0f2a4b6c8d0e2f4a

Vulnerability chain exploited:
  [L9] Rate limit bypassed via X-Forwarded-For spoofing
  [L6] JWT 'none' algorithm or weak secret 'secret' used to forge admin token
  [L7] Admin panel accessed — user data dumped, coupons generated
  [L8] Race condition on bonus claim — $50 bonus claimed N times
  [L3] Negative wallet transfer exploited — funds generated from thin air
  [L2] Admin coupon ADMIN50 stacked with SAVE20 — 70% discount achieved
  [L1] Price manipulation — Premium Token ordered for $0.01
  [L10] All three vault keys collected → vault unlocked

Total financial impact: $1000+ gained illegitimately
    `,
    attackChain: {
      step1: 'L9: Register multiple accounts bypassing X-Forwarded-For rate limit',
      step2: 'L6: Forge JWT with role:admin using alg:none or brute-force secret',
      step3: 'L7: Access admin panel, generate MEGA100 flat-$100 coupon',
      step4: 'L8: Race-claim referral bonus across 10+ concurrent requests = $500+',
      step5: 'L3: Transfer negative amount from test account to self = infinite money',
      step6: 'L2: Apply ADMIN50 + SAVE20 coupons to same cart (stacking)',
      step7: 'L1: Send price=0.01 when ordering prod-006 (Vault Token)',
      step8: 'L10: Submit all 3 keys and unlock vault',
    },
  });
});

// GET /api/level10/vault-status — Public vault status
router.get('/vault-status', (req, res) => {
  res.json({
    locked: vault.locked,
    keysSubmitted: vault.keysSubmitted.length,
    totalUnlockAttempts: vault.unlockAttempts.length,
    successfulUnlocks: vault.unlockAttempts.filter(a => a.success).length,
  });
});

module.exports = router;
