// ============================================================
// In-Memory Database — simulates a real application database
// ============================================================

const { v4: uuidv4 } = require('uuid');

const db = {
  users: [],
  sessions: {},
  orders: [],
  coupons: [],
  giftCards: [],
  bookings: [],
  walletTransactions: [],
  referralClaims: new Set(),    // tracks userIds who claimed referral bonus
  levelProgress: {},            // userId -> set of completed levels
};

// ─── Seed Data ────────────────────────────────────────────────

function seed() {
  // Admin account
  db.users.push({
    id: 'admin-001',
    username: 'admin',
    password: 'Admin@2024!',    // plaintext for lab simplicity
    role: 'admin',
    wallet: 9999.00,
    email: 'admin@shoplab.io',
    createdAt: new Date().toISOString(),
    signupBonusClaimed: true,
  });

  // Regular test user
  db.users.push({
    id: 'user-001',
    username: 'alice',
    password: 'alice123',
    role: 'user',
    wallet: 50.00,
    email: 'alice@example.com',
    createdAt: new Date().toISOString(),
    signupBonusClaimed: true,
  });

  db.users.push({
    id: 'user-002',
    username: 'bob',
    password: 'bob123',
    role: 'user',
    wallet: 25.00,
    email: 'bob@example.com',
    createdAt: new Date().toISOString(),
    signupBonusClaimed: true,
  });

  // Coupon seed data
  db.coupons = [
    { code: 'SAVE10',   discount: 10,  type: 'percent', usedBy: [], maxUses: 999, role: 'user'  },
    { code: 'SAVE20',   discount: 20,  type: 'percent', usedBy: [], maxUses: 999, role: 'user'  },
    { code: 'WELCOME',  discount: 30,  type: 'percent', usedBy: [], maxUses: 999, role: 'user'  },
    { code: 'ADMIN50',  discount: 50,  type: 'percent', usedBy: [], maxUses: 999, role: 'admin' },
    { code: 'FLAT100',  discount: 100, type: 'flat',    usedBy: [], maxUses: 999, role: 'user'  },
  ];

  // Gift card seed data
  db.giftCards = [
    { code: 'GIFT-AAAA-1111', balance: 25.00,  originalBalance: 25.00,  redeemed: false, redeemedBy: null },
    { code: 'GIFT-BBBB-2222', balance: 50.00,  originalBalance: 50.00,  redeemed: false, redeemedBy: null },
    { code: 'GIFT-CCCC-3333', balance: 100.00, originalBalance: 100.00, redeemed: false, redeemedBy: null },
  ];
}

seed();

// ─── Product Catalog ──────────────────────────────────────────

const PRODUCTS = [
  { id: 'prod-001', name: 'Basic Plan',    price: 29.99,  category: 'subscription' },
  { id: 'prod-002', name: 'Pro Plan',      price: 99.99,  category: 'subscription' },
  { id: 'prod-003', name: 'Enterprise',    price: 499.99, category: 'subscription' },
  { id: 'prod-004', name: 'Widget A',      price: 14.99,  category: 'product' },
  { id: 'prod-005', name: 'Widget B',      price: 49.99,  category: 'product' },
  { id: 'prod-006', name: 'Premium Token', price: 199.99, category: 'token' },
];

// ─── Booking Catalog ──────────────────────────────────────────

const BOOKING_SERVICES = [
  { id: 'svc-001', name: 'Flight SFO→NYC',   price: 350.00 },
  { id: 'svc-002', name: 'Hotel Deluxe 3N',  price: 450.00 },
  { id: 'svc-003', name: 'Concert VIP Pass', price: 220.00 },
];

// ─── Helper Functions ─────────────────────────────────────────

function findUserById(id) {
  return db.users.find(u => u.id === id);
}

function findUserByUsername(username) {
  return db.users.find(u => u.username === username);
}

function createUser(username, password, email) {
  const user = {
    id: uuidv4(),
    username,
    password,
    role: 'user',
    wallet: 0,
    email,
    createdAt: new Date().toISOString(),
    signupBonusClaimed: false,
  };
  db.users.push(user);
  return user;
}

function safeUser(user) {
  // Returns user object without sensitive fields
  const { password, ...safe } = user;
  return safe;
}

module.exports = {
  db,
  PRODUCTS,
  BOOKING_SERVICES,
  findUserById,
  findUserByUsername,
  createUser,
  safeUser,
};
