// ============================================================
// Rate Limiter Middleware
// VULNERABILITY (Level 9): IP extracted from X-Forwarded-For header (spoofable)
// ============================================================

const attempts = {};  // ip -> { count, resetAt }

function getClientIP(req) {
  // INTENTIONAL BUG: Trust X-Forwarded-For without validation
  // Attackers can spoof this header to bypass rate limiting
  const forwarded = req.headers['x-forwarded-for'];
  if (forwarded) {
    return forwarded.split(',')[0].trim();
  }
  return req.connection.remoteAddress || req.ip;
}

function rateLimiter(maxAttempts, windowMs) {
  return function (req, res, next) {
    const ip = getClientIP(req);
    const now = Date.now();

    if (!attempts[ip] || now > attempts[ip].resetAt) {
      attempts[ip] = { count: 0, resetAt: now + windowMs };
    }

    attempts[ip].count++;

    if (attempts[ip].count > maxAttempts) {
      return res.status(429).json({
        error: 'Too many requests',
        retryAfter: Math.ceil((attempts[ip].resetAt - now) / 1000),
        // INFORMATION LEAK: Exposes internal IP used for tracking
        trackedIP: ip,
      });
    }

    next();
  };
}

module.exports = { rateLimiter, getClientIP };
