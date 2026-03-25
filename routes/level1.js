// ============================================================
// Level 1: Client-Side Price Manipulation
// Scenario: E-commerce shop trusts price sent from the browser
// Vulnerability: Server uses client-provided price instead of DB price
// ============================================================

const express = require('express');
const router = express.Router();
const { v4: uuidv4 } = require('uuid');
const { db, PRODUCTS, findUserById } = require('../db');
const { requireAuth } = require('../middleware/auth');

// GET /api/level1/products — List all products
router.get('/products', (req, res) => {
  res.json({ products: PRODUCTS });
});

// POST /api/level1/order — Place an order
// VULNERABILITY: Price comes from request body, not from server-side product lookup
router.post('/order', requireAuth, (req, res) => {
  const { product_id, quantity, price } = req.body;  // BUG: price from client

  if (!product_id || !quantity) {
    return res.status(400).json({ error: 'product_id and quantity are required' });
  }

  // Server looks up product to confirm it exists...
  const product = PRODUCTS.find(p => p.id === product_id);
  if (!product) {
    return res.status(404).json({ error: 'Product not found' });
  }

  const user = findUserById(req.user.userId);
  if (!user) return res.status(404).json({ error: 'User not found' });

  // INTENTIONAL BUG: Use price from client, not product.price
  const unitPrice = parseFloat(price) || product.price;
  const total = unitPrice * parseInt(quantity);

  if (user.wallet < total) {
    return res.status(400).json({ error: 'Insufficient wallet balance', balance: user.wallet });
  }

  user.wallet -= total;

  const order = {
    id: uuidv4(),
    userId: user.id,
    level: 1,
    product: product.name,
    product_id,
    quantity: parseInt(quantity),
    unitPrice,                    // stored price (client-controlled)
    originalPrice: product.price, // what it should have been
    total,
    status: 'completed',
    createdAt: new Date().toISOString(),
  };

  db.orders.push(order);

  res.json({
    message: 'Order placed successfully',
    order,
    walletBalance: user.wallet,
    // Flag included if user exploited the price manipulation
    flag: unitPrice < product.price ? 'L1{pr1c3_m4n1pul4t10n_m4st3r}' : null,
  });
});

// GET /api/level1/orders — View own orders
router.get('/orders', requireAuth, (req, res) => {
  const userOrders = db.orders.filter(o => o.userId === req.user.userId && o.level === 1);
  res.json({ orders: userOrders });
});

module.exports = router;
