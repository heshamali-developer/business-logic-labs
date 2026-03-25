// ============================================================
// Level 3: Gift Card / Wallet Logic Flaw
// Scenario: Users can redeem gift cards and transfer wallet balance
// Vulnerability 1: Negative transfer amount creates money from nothing
// Vulnerability 2: Partial redemption allows card to be reused
// ============================================================

const express = require('express');
const router = express.Router();
const { v4: uuidv4 } = require('uuid');
const { db, findUserById, findUserByUsername } = require('../db');
const { requireAuth } = require('../middleware/auth');

// GET /api/level3/giftcards — List available gift cards (for testing)
router.get('/giftcards', (req, res) => {
  res.json({
    availableCodes: db.giftCards
      .filter(g => !g.redeemed)
      .map(g => ({ code: g.code, balance: g.balance })),
    hint: 'Try redeeming a gift card with a specific amount parameter...',
  });
});

// POST /api/level3/redeem — Redeem a gift card
// VULNERABILITY: Optional 'amount' param lets attacker partially drain card across requests
// The redeemed flag only sets when balance hits 0, so partial redemptions can repeat
router.post('/redeem', requireAuth, (req, res) => {
  const { code, amount } = req.body;

  const card = db.giftCards.find(g => g.code === code);
  if (!card) return res.status(404).json({ error: 'Gift card not found' });
  if (card.redeemed) return res.status(400).json({ error: 'Gift card already fully redeemed' });

  const user = findUserById(req.user.userId);

  // INTENTIONAL BUG: If amount is provided, only that much is redeemed
  // The card is NOT marked redeemed until balance hits 0
  // A user can redeem the same card in chunks — or even negative amounts
  let redeemAmount = amount ? parseFloat(amount) : card.balance;

  // INTENTIONAL BUG: No check that redeemAmount is positive
  if (redeemAmount > card.balance) {
    redeemAmount = card.balance;
  }

  card.balance -= redeemAmount;
  user.wallet += redeemAmount;

  // Card only marked redeemed when fully depleted
  if (card.balance <= 0) {
    card.redeemed = true;
    card.redeemedBy = user.id;
  }

  db.walletTransactions.push({
    id: uuidv4(),
    userId: user.id,
    type: 'gift_card_redeem',
    amount: redeemAmount,
    cardCode: code,
    createdAt: new Date().toISOString(),
  });

  const flags = [];
  if (redeemAmount < 0) flags.push('L3{n3g4t1v3_r3d3mpt10n}');
  if (card.redeemed && card.balance === 0 && amount && parseFloat(amount) < card.originalBalance)
    flags.push('L3{p4rt14l_r3d3mpt10n_r3us3}');

  res.json({
    message: 'Gift card redeemed',
    redeemed: redeemAmount,
    cardRemainingBalance: card.balance,
    walletBalance: user.wallet,
    flags: flags.length ? flags : null,
  });
});

// POST /api/level3/transfer — Transfer wallet balance to another user
// VULNERABILITY: No check that amount is positive — negative transfer = steal from target
router.post('/transfer', requireAuth, (req, res) => {
  const { to_username, amount } = req.body;

  if (!to_username || amount === undefined) {
    return res.status(400).json({ error: 'to_username and amount required' });
  }

  const sender = findUserById(req.user.userId);
  const recipient = findUserByUsername(to_username);

  if (!recipient) return res.status(404).json({ error: 'Recipient user not found' });
  if (recipient.id === sender.id) {
    // INTENTIONAL BUG: self-transfer is allowed — combined with negative amount,
    // this does nothing obvious, but transfer to admin with negative value drains admin
    return res.status(400).json({ error: 'Cannot transfer to yourself' });
  }

  const transferAmount = parseFloat(amount);

  // INTENTIONAL BUG: Only checks positive balance for positive transfers
  // Negative transfers bypass the balance check entirely
  if (transferAmount > 0 && sender.wallet < transferAmount) {
    return res.status(400).json({ error: 'Insufficient balance' });
  }

  sender.wallet -= transferAmount;     // negative amount = sender wallet INCREASES
  recipient.wallet += transferAmount;  // negative amount = recipient wallet DECREASES

  db.walletTransactions.push({
    id: uuidv4(),
    userId: sender.id,
    type: 'transfer_out',
    amount: -transferAmount,
    to: recipient.username,
    createdAt: new Date().toISOString(),
  });

  const flags = [];
  if (transferAmount < 0) flags.push('L3{n3g4t1v3_tr4nsf3r_m0n3y_g3n}');

  res.json({
    message: 'Transfer completed',
    amount: transferAmount,
    senderBalance: sender.wallet,
    flags: flags.length ? flags : null,
  });
});

// GET /api/level3/transactions — View wallet transaction history
router.get('/transactions', requireAuth, (req, res) => {
  const txns = db.walletTransactions.filter(t => t.userId === req.user.userId);
  res.json({ transactions: txns });
});

module.exports = router;
