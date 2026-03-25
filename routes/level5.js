// ============================================================
// Level 5: Broken Validation Between Services
// Scenario: Travel booking platform — Booking Service ≠ Payment Service
// Vulnerability: Payment service does not verify amount matches booking price
//               Booking can be paid with ANY amount (even $0.01)
//               Also: booking details can be changed after payment intent is created
// ============================================================

const express = require('express');
const router = express.Router();
const { v4: uuidv4 } = require('uuid');
const { db, BOOKING_SERVICES, findUserById } = require('../db');
const { requireAuth } = require('../middleware/auth');

// Pending payment intents — simulates a separate payment microservice
const paymentIntents = {};

// GET /api/level5/services — List bookable services
router.get('/services', (req, res) => {
  res.json({ services: BOOKING_SERVICES });
});

// POST /api/level5/book — Create a booking (locks in price)
router.post('/book', requireAuth, (req, res) => {
  const { service_id, date, passengers } = req.body;

  const service = BOOKING_SERVICES.find(s => s.id === service_id);
  if (!service) return res.status(404).json({ error: 'Service not found' });

  const qty = parseInt(passengers) || 1;
  const lockedPrice = service.price * qty;  // Price is locked at booking time

  const booking = {
    id: uuidv4(),
    userId: req.user.userId,
    service: service.name,
    service_id,
    date: date || new Date().toISOString(),
    passengers: qty,
    lockedPrice,          // This is the authoritative price
    status: 'pending',
    paymentId: null,
    createdAt: new Date().toISOString(),
  };

  db.bookings.push(booking);

  res.json({
    message: 'Booking created. Proceed to payment.',
    bookingId: booking.id,
    booking,
    nextStep: 'POST /api/level5/pay',
  });
});

// POST /api/level5/pay — Process payment for a booking
// VULNERABILITY: Payment service accepts 'amount' from client, not from booking record
// No server-side cross-check between booking.lockedPrice and request amount
router.post('/pay', requireAuth, (req, res) => {
  const { booking_id, amount, payment_method } = req.body;

  const booking = db.bookings.find(b => b.id === booking_id);
  if (!booking) return res.status(404).json({ error: 'Booking not found' });
  if (booking.userId !== req.user.userId) return res.status(403).json({ error: 'Not your booking' });
  if (booking.status === 'paid') return res.status(400).json({ error: 'Already paid' });

  const user = findUserById(req.user.userId);

  // INTENTIONAL BUG: Uses amount from request body, not booking.lockedPrice
  const chargedAmount = parseFloat(amount) || booking.lockedPrice;

  if (user.wallet < chargedAmount) {
    return res.status(400).json({ error: 'Insufficient balance', balance: user.wallet });
  }

  user.wallet -= chargedAmount;
  booking.status = 'paid';
  booking.chargedAmount = chargedAmount;      // What was actually charged
  booking.paymentId = uuidv4();
  booking.paidAt = new Date().toISOString();

  const amountMismatch = chargedAmount < booking.lockedPrice;

  res.json({
    message: 'Payment successful! Booking confirmed.',
    booking,
    walletBalance: user.wallet,
    flag: amountMismatch ? 'L5{pr1c3_m1sm4tch_p4ym3nt_byp4ss}' : null,
    audit: {
      lockedPrice: booking.lockedPrice,
      chargedAmount,
      difference: booking.lockedPrice - chargedAmount,
    },
  });
});

// POST /api/level5/upgrade — Upgrade booking AFTER payment
// VULNERABILITY: Allows upgrading booking (changing service) after payment is processed
// Attacker pays for cheapest service, then upgrades to most expensive
router.post('/upgrade', requireAuth, (req, res) => {
  const { booking_id, new_service_id } = req.body;

  const booking = db.bookings.find(b => b.id === booking_id);
  if (!booking) return res.status(404).json({ error: 'Booking not found' });
  if (booking.userId !== req.user.userId) return res.status(403).json({ error: 'Not your booking' });

  // INTENTIONAL BUG: Allows upgrade even after payment, no additional charge
  const newService = BOOKING_SERVICES.find(s => s.id === new_service_id);
  if (!newService) return res.status(404).json({ error: 'Service not found' });

  const oldService = booking.service;
  booking.service = newService.name;
  booking.service_id = new_service_id;
  // Note: chargedAmount is NOT updated — user paid old price for new service

  res.json({
    message: 'Booking upgraded successfully',
    oldService,
    newService: newService.name,
    originalCharge: booking.chargedAmount,
    newServicePrice: newService.price,
    flag: newService.price > (booking.chargedAmount || booking.lockedPrice)
      ? 'L5{fr33_upgr4d3_4ft3r_p4ym3nt}' : null,
    booking,
  });
});

// GET /api/level5/bookings — View own bookings
router.get('/bookings', requireAuth, (req, res) => {
  const userBookings = db.bookings.filter(b => b.userId === req.user.userId);
  res.json({ bookings: userBookings });
});

module.exports = router;
