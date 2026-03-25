// ============================================================
// Level 4: Multi-Step Workflow Bypass
// Scenario: Premium subscription checkout with 3-step flow
//   Step 1: Select plan  →  Step 2: Enter payment info  →  Step 3: Confirm
// Vulnerability: Step 3 only checks Step 1 completion, payment step is skipped silently
// ============================================================

const express = require('express');
const router = express.Router();
const { v4: uuidv4 } = require('uuid');
const { db, PRODUCTS, findUserById } = require('../db');
const { requireAuth } = require('../middleware/auth');

// Checkout sessions store state server-side
const checkoutSessions = {};

// POST /api/level4/start — Step 1: Start checkout, select plan
router.post('/start', requireAuth, (req, res) => {
  const { plan_id } = req.body;

  const plan = PRODUCTS.find(p => p.id === plan_id);
  if (!plan) return res.status(404).json({ error: 'Plan not found' });

  const sessionId = uuidv4();
  checkoutSessions[sessionId] = {
    id: sessionId,
    userId: req.user.userId,
    plan,
    completedSteps: [1],   // Step 1 complete
    paymentInfo: null,
    paymentVerified: false,
    createdAt: new Date().toISOString(),
  };

  res.json({
    sessionId,
    message: 'Step 1 complete. Proceed to payment.',
    nextStep: '/api/level4/payment',
    plan,
  });
});

// POST /api/level4/payment — Step 2: Submit payment info
router.post('/payment', requireAuth, (req, res) => {
  const { session_id, card_number, expiry, cvv } = req.body;

  const session = checkoutSessions[session_id];
  if (!session) return res.status(404).json({ error: 'Session not found' });
  if (session.userId !== req.user.userId) return res.status(403).json({ error: 'Not your session' });
  if (!session.completedSteps.includes(1)) return res.status(400).json({ error: 'Complete step 1 first' });

  // Simulate payment processing
  if (!card_number || !expiry || !cvv) {
    return res.status(400).json({ error: 'Payment info required' });
  }

  session.paymentInfo = { card_last4: card_number.slice(-4), expiry };
  session.paymentVerified = true;
  session.completedSteps.push(2);

  res.json({
    message: 'Payment info saved. Proceed to confirmation.',
    nextStep: '/api/level4/confirm',
    sessionId: session_id,
  });
});

// POST /api/level4/confirm — Step 3: Confirm order
// VULNERABILITY: Only checks step 1 is complete, not step 2
// Attacker can go from Step 1 directly to Step 3, skipping payment entirely
router.post('/confirm', requireAuth, (req, res) => {
  const { session_id } = req.body;

  const session = checkoutSessions[session_id];
  if (!session) return res.status(404).json({ error: 'Session not found' });
  if (session.userId !== req.user.userId) return res.status(403).json({ error: 'Not your session' });

  // INTENTIONAL BUG: Only checks step 1, not step 2 (payment)
  if (!session.completedSteps.includes(1)) {
    return res.status(400).json({ error: 'Invalid checkout state' });
  }

  // Should also check: session.completedSteps.includes(2) && session.paymentVerified
  // But it doesn't — so payment step is entirely skippable

  const user = findUserById(req.user.userId);
  const paymentBypassed = !session.paymentVerified;

  const order = {
    id: uuidv4(),
    userId: user.id,
    level: 4,
    plan: session.plan,
    paymentMethod: session.paymentInfo ? `**** ${session.paymentInfo.card_last4}` : 'NONE (BYPASSED)',
    paymentVerified: session.paymentVerified,
    total: paymentBypassed ? 0 : session.plan.price,
    status: 'completed',
    createdAt: new Date().toISOString(),
  };

  db.orders.push(order);
  delete checkoutSessions[session_id];

  res.json({
    message: 'Order confirmed!',
    order,
    flag: paymentBypassed ? 'L4{w0rkfl0w_byp4ss_fr33_pr3m1um}' : null,
    warning: paymentBypassed ? 'Payment step was bypassed' : null,
  });
});

// GET /api/level4/plans — List subscription plans
router.get('/plans', (req, res) => {
  res.json({
    plans: PRODUCTS.filter(p => p.category === 'subscription'),
    checkoutFlow: ['POST /api/level4/start', 'POST /api/level4/payment', 'POST /api/level4/confirm'],
  });
});

// GET /api/level4/session/:id — View session state (debugging endpoint left in)
// VULNERABILITY: Exposes internal checkout state to any authenticated user
router.get('/session/:id', requireAuth, (req, res) => {
  const session = checkoutSessions[req.params.id];
  if (!session) return res.status(404).json({ error: 'Session not found' });
  // INTENTIONAL BUG: No ownership check — any user can view any session
  res.json({ session });
});

module.exports = router;
