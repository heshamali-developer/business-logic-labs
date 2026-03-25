// ============================================================
// Level 2: Coupon Abuse — Reuse & Stacking
// Scenario: Online checkout with coupon system
// Vulnerability: No per-order deduplication; coupons can be stacked
//               and ADMIN50 coupon has no role enforcement
// ============================================================

const express = require('express');
const router = express.Router();
const { v4: uuidv4 } = require('uuid');
const { db, PRODUCTS, findUserById } = require('../db');
const { requireAuth } = require('../middleware/auth');

// Active carts — stored per-session in memory
const carts = {};

// GET /api/level2/products
router.get('/products', (req, res) => {
  res.json({ products: PRODUCTS });
});

// POST /api/level2/cart — Create a cart with items
router.post('/cart', requireAuth, (req, res) => {
  const { items } = req.body;  // [{product_id, quantity}]

  if (!items || !Array.isArray(items)) {
    return res.status(400).json({ error: 'items array required' });
  }

  let subtotal = 0;
  const cartItems = [];

  for (const item of items) {
    const product = PRODUCTS.find(p => p.id === item.product_id);
    if (!product) return res.status(404).json({ error: `Product ${item.product_id} not found` });
    const qty = parseInt(item.quantity) || 1;
    subtotal += product.price * qty;
    cartItems.push({ ...product, quantity: qty });
  }

  const cartId = uuidv4();
  carts[cartId] = {
    id: cartId,
    userId: req.user.userId,
    items: cartItems,
    subtotal,
    discount: 0,
    appliedCoupons: [],  // VULNERABILITY: this list exists but is never enforced properly
    createdAt: new Date().toISOString(),
  };

  res.json({ cartId, cart: carts[cartId] });
});

// POST /api/level2/apply-coupon
// VULNERABILITY 1: No check if coupon was already applied to THIS cart
// VULNERABILITY 2: Coupons can be stacked (multiple applied to same cart)
// VULNERABILITY 3: ADMIN50 coupon has no role check (admin coupon usable by all)
router.post('/apply-coupon', requireAuth, (req, res) => {
  const { cart_id, coupon_code } = req.body;

  const cart = carts[cart_id];
  if (!cart) return res.status(404).json({ error: 'Cart not found' });
  if (cart.userId !== req.user.userId) return res.status(403).json({ error: 'Not your cart' });

  const coupon = db.coupons.find(c => c.code === coupon_code.toUpperCase());
  if (!coupon) return res.status(404).json({ error: 'Invalid coupon code' });

  // INTENTIONAL BUG: No check for coupon.role against req.user.role
  // ADMIN50 is accessible to any user

  // INTENTIONAL BUG: Only checks if THIS USER has used this coupon globally
  // but not if this coupon is already on THIS CART
  // Also: coupon.usedBy tracks globally, but the check per-cart is missing entirely
  // So the same coupon can be applied to the same cart multiple times

  // Apply discount
  let discountAmount = 0;
  const currentTotal = cart.subtotal - cart.discount;

  if (coupon.type === 'percent') {
    discountAmount = (currentTotal * coupon.discount) / 100;
  } else if (coupon.type === 'flat') {
    discountAmount = Math.min(coupon.discount, currentTotal);
  }

  cart.discount += discountAmount;
  cart.appliedCoupons.push(coupon_code.toUpperCase());

  // Track globally (but not per-cart — that's the bug)
  if (!coupon.usedBy.includes(req.user.userId)) {
    coupon.usedBy.push(req.user.userId);
  }

  const newTotal = Math.max(0, cart.subtotal - cart.discount);

  res.json({
    message: 'Coupon applied',
    couponApplied: coupon_code.toUpperCase(),
    discountAmount,
    appliedCoupons: cart.appliedCoupons,
    subtotal: cart.subtotal,
    totalDiscount: cart.discount,
    finalTotal: newTotal,
  });
});

// POST /api/level2/checkout — Finalize order
router.post('/checkout', requireAuth, (req, res) => {
  const { cart_id } = req.body;

  const cart = carts[cart_id];
  if (!cart) return res.status(404).json({ error: 'Cart not found' });
  if (cart.userId !== req.user.userId) return res.status(403).json({ error: 'Not your cart' });

  const user = findUserById(req.user.userId);
  const finalTotal = Math.max(0, cart.subtotal - cart.discount);

  if (user.wallet < finalTotal) {
    return res.status(400).json({ error: 'Insufficient wallet balance', balance: user.wallet });
  }

  user.wallet -= finalTotal;

  const order = {
    id: uuidv4(),
    userId: user.id,
    level: 2,
    items: cart.items,
    subtotal: cart.subtotal,
    totalDiscount: cart.discount,
    finalTotal,
    appliedCoupons: cart.appliedCoupons,
    status: 'completed',
    createdAt: new Date().toISOString(),
  };

  db.orders.push(order);
  delete carts[cart_id];

  const flags = [];
  if (cart.appliedCoupons.length > 1) flags.push('L2{c0up0n_st4ck1ng_4bus3}');
  if (cart.appliedCoupons.filter(c => c === cart.appliedCoupons[0]).length > 1)
    flags.push('L2{s4m3_c0up0n_r3us3d}');
  if (cart.appliedCoupons.includes('ADMIN50')) flags.push('L2{4dm1n_c0up0n_byp4ss}');

  res.json({
    message: 'Order completed',
    order,
    walletBalance: user.wallet,
    flags: flags.length ? flags : null,
  });
});

// GET /api/level2/coupons — Shows available coupons (hints for attackers)
router.get('/coupons', requireAuth, (req, res) => {
  // Only shows user-tier coupons — admin coupon is hidden (but guessable)
  const visible = db.coupons
    .filter(c => c.role === 'user')
    .map(c => ({ code: c.code, discount: c.discount, type: c.type }));
  res.json({ coupons: visible });
});

module.exports = router;
