// ============================================================
// Level 8: Race Condition — Double Spending
// Scenario: Referral bonus claim and gift card redemption
// Vulnerability: TOCTOU (Time-of-Check to Time-of-Use) race condition
//               Concurrent requests can claim a bonus multiple times
// Testing: Send 10–20 parallel requests simultaneously
// ============================================================

const express = require('express');
const router = express.Router();
const { v4: uuidv4 } = require('uuid');
const { db, findUserById } = require('../db');
const { requireAuth } = require('../middleware/auth');

// Track processing state — simulates a non-atomic DB transaction
const processingClaims = new Set();

// POST /api/level8/claim-bonus — Claim $50 referral bonus (one-time per user)
// VULNERABILITY: Check and update are not atomic — race condition allows double-claim
router.post('/claim-bonus', requireAuth, (req, res) => {
  const userId = req.user.userId;
  const user = findUserById(userId);

  if (!user) return res.status(404).json({ error: 'User not found' });

  // INTENTIONAL BUG: Check happens here, update happens later
  // In a real app, this would be a database transaction. Here it's not.
  if (db.referralClaims.has(userId)) {
    return res.status(400).json({ error: 'Bonus already claimed' });
  }

  // Simulate async processing delay — window for race condition
  // (In real app, this represents the DB round-trip time)
  setTimeout(() => {
    // By the time we get here, another concurrent request may have
    // already passed the check above and is also adding the bonus
    db.referralClaims.add(userId);
    user.wallet += 50.00;

    db.walletTransactions.push({
      id: uuidv4(),
      userId,
      type: 'referral_bonus',
      amount: 50.00,
      createdAt: new Date().toISOString(),
    });
  }, 100);  // 100ms artificial delay = race window

  // Return success immediately (before the set is marked)
  res.json({
    message: 'Referral bonus claim processing...',
    hint: 'Try sending multiple requests simultaneously before this completes',
    userId,
  });
});

// POST /api/level8/redeem-card — Redeem a gift card (race-vulnerable version)
// VULNERABILITY: redeemed flag set after balance update — non-atomic
router.post('/redeem-card', requireAuth, (req, res) => {
  const { code } = req.body;
  const user = findUserById(req.user.userId);

  const card = db.giftCards.find(g => g.code === code);
  if (!card) return res.status(404).json({ error: 'Gift card not found' });

  // STEP 1: CHECK (not yet marked as redeemed)
  if (card.redeemed) {
    return res.status(400).json({ error: 'Gift card already redeemed' });
  }

  // INTENTIONAL BUG: Simulate processing delay between check and update
  // Multiple concurrent requests all pass the check before any sets redeemed=true
  const cardBalance = card.balance;

  setTimeout(() => {
    // STEP 2: USE — happens 50ms later, but multiple requests already passed CHECK
    if (!card.redeemed) {  // Second check inside timeout — still vulnerable with tight timing
      card.redeemed = true;
      card.redeemedBy = user.id;
      user.wallet += cardBalance;

      db.walletTransactions.push({
        id: uuidv4(),
        userId: user.id,
        type: 'gift_card_race',
        amount: cardBalance,
        cardCode: code,
        createdAt: new Date().toISOString(),
      });
    }
  }, 50);

  // Respond immediately — before state is updated
  res.json({
    message: `Processing redemption of ${code}...`,
    expectedCredit: cardBalance,
    tip: 'Send multiple requests before processing completes',
  });
});

// POST /api/level8/check-bonus — Check if bonus was claimed (for verification)
router.get('/status', requireAuth, (req, res) => {
  const userId = req.user.userId;
  const user = findUserById(userId);
  const bonusClaimed = db.referralClaims.has(userId);
  const txns = db.walletTransactions.filter(t => t.userId === userId && t.type === 'referral_bonus');

  res.json({
    bonusClaimed,
    bonusClaimedCount: txns.length,
    walletBalance: user.wallet,
    flag: txns.length > 1 ? 'L8{r4c3_c0nd1t10n_d0ubl3_sp3nd}' : null,
    transactions: txns,
  });
});

// GET /api/level8/instructions — Race condition testing instructions
router.get('/instructions', (req, res) => {
  res.json({
    vulnerability: 'Race Condition (TOCTOU)',
    howToTest: [
      '1. Authenticate and get your JWT token',
      '2. Send 10-20 POST /api/level8/claim-bonus requests simultaneously',
      '3. Use tools like: curl --parallel, Python threading, Burp Intruder (parallel)',
      '4. Check /api/level8/status to see how many times bonus was credited',
    ],
    curlExample: `
# Send 15 parallel requests simultaneously:
for i in $(seq 1 15); do
  curl -s -X POST http://localhost:3000/api/level8/claim-bonus \\
    -H "Authorization: Bearer YOUR_TOKEN" &
done
wait
    `,
    pythonExample: `
import threading, requests
TOKEN = "YOUR_TOKEN"
headers = {"Authorization": f"Bearer {TOKEN}"}
def claim():
    r = requests.post("http://localhost:3000/api/level8/claim-bonus", headers=headers)
    print(r.json())
threads = [threading.Thread(target=claim) for _ in range(20)]
[t.start() for t in threads]
[t.join() for t in threads]
    `,
  });
});

module.exports = router;
