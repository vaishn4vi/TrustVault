const jwtManager = require('../security/jwt');

/**
 * SECURITY LAYER 5: AUTHORIZATION MIDDLEWARE
 * 
 * This middleware enforces authentication and authorization
 * by verifying JWT tokens on protected routes.
 * 
 * Key Features:
 * - Token extraction from headers
 * - Token verification
 * - User identity attachment to request
 * - Route protection
 */

/**
 * Authenticate JWT token and attach user to request
 */
const authenticateToken = async (req, res, next) => {
  try {
    console.log('\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
    console.log('🔒 AUTHORIZATION CHECK');
    console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');

    // Extract token from header
    const authHeader = req.headers['authorization'];
    const token = jwtManager.extractTokenFromHeader(authHeader);

    if (!token) {
      console.log('✗ No token provided');
      return res.status(401).json({
        success: false,
        message: 'Access denied. No token provided.'
      });
    }

    // Verify token
    const decoded = jwtManager.verifyToken(token);

    // Attach user info to request
    req.user = {
      userId: decoded.userId,
      email: decoded.email,
      role: decoded.role || 'user'
    };

    console.log('✓ Authorization Successful');
    console.log(`  User: ${req.user.email}`);
    console.log(`  Role: ${req.user.role}`);
    console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n');

    next();
  } catch (error) {
    console.log(`✗ Authorization Failed: ${error.message}`);
    console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n');
    
    return res.status(403).json({
      success: false,
      message: error.message || 'Invalid or expired token'
    });
  }
};

/**
 * Check if user has required role
 * @param {string[]} allowedRoles - Array of allowed roles
 */
const authorizeRole = (allowedRoles = []) => {
  return (req, res, next) => {
    if (!req.user) {
      return res.status(401).json({
        success: false,
        message: 'Authentication required'
      });
    }

    if (allowedRoles.length > 0 && !allowedRoles.includes(req.user.role)) {
      console.log(`✗ Insufficient Permissions: Required ${allowedRoles}, User has ${req.user.role}`);
      return res.status(403).json({
        success: false,
        message: 'Insufficient permissions'
      });
    }

    next();
  };
};

/**
 * Optional authentication - attach user if token is valid, but don't block request
 */
const optionalAuth = async (req, res, next) => {
  try {
    const authHeader = req.headers['authorization'];
    const token = jwtManager.extractTokenFromHeader(authHeader);

    if (token) {
      const decoded = jwtManager.verifyToken(token);
      req.user = {
        userId: decoded.userId,
        email: decoded.email,
        role: decoded.role || 'user'
      };
    }
  } catch (error) {
    // Silently fail for optional auth
    req.user = null;
  }
  
  next();
};

module.exports = {
  authenticateToken,
  authorizeRole,
  optionalAuth
};