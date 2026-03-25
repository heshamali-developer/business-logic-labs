// ============================================================
// ShopLab — Business Logic Vulnerability Lab
// Multi-level CTF/pentest training platform
// ============================================================

const express = require('express');
const bodyParser = require('body-parser');
const cors = require('cors');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;

// ─── Middleware ───────────────────────────────────────────────
app.use(cors());
app.use(bodyParser.json());
app.use(bodyParser.urlencoded({ extended: true }));
app.use(express.static(path.join(__dirname, 'public')));

// Request logger — shows all API calls for recon practice
app.use((req, res, next) => {
  if (req.path.startsWith('/api')) {
    console.log(`[${new Date().toISOString()}] ${req.method} ${req.path} | IP: ${req.ip} | XFF: ${req.headers['x-forwarded-for'] || 'none'}`);
  }
  next();
});

// ─── API Routes ───────────────────────────────────────────────
app.use('/api/auth',    require('./routes/auth'));
app.use('/api/level1',  require('./routes/level1'));
app.use('/api/level2',  require('./routes/level2'));
app.use('/api/level3',  require('./routes/level3'));
app.use('/api/level4',  require('./routes/level4'));
app.use('/api/level5',  require('./routes/level5'));
app.use('/api/level6',  require('./routes/level6'));
app.use('/api/level7',  require('./routes/level7'));
app.use('/api/level8',  require('./routes/level8'));
app.use('/api/level9',  require('./routes/level9'));
app.use('/api/level10', require('./routes/level10'));

// ─── Meta / Recon Endpoint ────────────────────────────────────
// INFORMATION LEAK: API map helps students understand attack surface
app.get('/api', (req, res) => {
  res.json({
    name: 'ShopLab Enterprise API',
    version: '2.4.1',
    description: 'E-Commerce & Subscription Platform',
    environment: 'production',   // Lying about environment
    levels: {
      1:  { title: 'Price Manipulation',          endpoint: '/api/level1' },
      2:  { title: 'Coupon Abuse',                endpoint: '/api/level2' },
      3:  { title: 'Gift Card Logic Flaw',        endpoint: '/api/level3' },
      4:  { title: 'Workflow Bypass',             endpoint: '/api/level4' },
      5:  { title: 'Payment Service Mismatch',    endpoint: '/api/level5' },
      6:  { title: 'JWT Misuse',                  endpoint: '/api/level6' },
      7:  { title: 'Admin Panel / PrivEsc',       endpoint: '/api/level7' },
      8:  { title: 'Race Condition',              endpoint: '/api/level8' },
      9:  { title: 'Rate Limit Bypass',           endpoint: '/api/level9' },
      10: { title: 'Full Chain Exploit',          endpoint: '/api/level10' },
    },
    defaultCredentials: {
      admin: { username: 'admin', password: 'Admin@2024!' },
      user1: { username: 'alice', password: 'alice123' },
      user2: { username: 'bob',   password: 'bob123' },
    },
    jwtNote: 'Tokens are signed with HS256. Algorithm header is honored.',
  });
});

// ─── Serve Frontend SPA ───────────────────────────────────────
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// ─── Error Handler ────────────────────────────────────────────
app.use((err, req, res, next) => {
  console.error(err.stack);
  res.status(500).json({ error: 'Internal server error', details: err.message });
});

app.listen(PORT, () => {
  console.log(`
╔══════════════════════════════════════════════════════════╗
║      ShopLab — Business Logic Vulnerability Lab          ║
║      Running at: http://localhost:${PORT}                   ║
╠══════════════════════════════════════════════════════════╣
║  Credentials:  admin/Admin@2024!  alice/alice123         ║
║  API Map:      http://localhost:${PORT}/api                 ║
║  Lab Guide:    http://localhost:${PORT}/                    ║
╚══════════════════════════════════════════════════════════╝
  `);
});

module.exports = app;
