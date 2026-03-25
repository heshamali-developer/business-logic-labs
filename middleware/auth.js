// ============================================================
// Authentication Middleware
// ============================================================

const jwt = require('jsonwebtoken');

// VULNERABILITY (Level 6): Weak, hardcoded secret
const JWT_SECRET = 'secret';
const JWT_SECRET_ADMIN = 'supersecretadmin2024';

function signToken(payload) {
  return jwt.sign(payload, JWT_SECRET, { expiresIn: '24h' });
}

// VULNERABILITY (Level 6): accepts 'none' algorithm + does not verify 'alg' header
function verifyToken(token) {
  // Decode header without verification first
  const parts = token.split('.');
  if (parts.length !== 3) return null;

  try {
    const header = JSON.parse(Buffer.from(parts[0], 'base64').toString());

    // INTENTIONAL BUG: If algorithm is 'none', skip signature verification
    if (header.alg === 'none') {
      return JSON.parse(Buffer.from(parts[1], 'base64').toString());
    }

    // Normal verification with weak secret
    return jwt.verify(token, JWT_SECRET);
  } catch (e) {
    return null;
  }
}

// Middleware: require valid JWT
function requireAuth(req, res, next) {
  const authHeader = req.headers['authorization'];
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Authentication required' });
  }

  const token = authHeader.split(' ')[1];
  const payload = verifyToken(token);

  if (!payload) {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }

  req.user = payload;
  next();
}

// Middleware: require admin role
// VULNERABILITY (Level 7): Role is taken directly from JWT claim without DB verification
function requireAdmin(req, res, next) {
  const authHeader = req.headers['authorization'];
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Authentication required' });
  }

  const token = authHeader.split(' ')[1];
  const payload = verifyToken(token);

  if (!payload) {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }

  // INTENTIONAL BUG: trusts role from JWT payload, never checks DB
  if (payload.role !== 'admin') {
    return res.status(403).json({ error: 'Admin access required' });
  }

  req.user = payload;
  next();
}

module.exports = { signToken, verifyToken, requireAuth, requireAdmin, JWT_SECRET };
