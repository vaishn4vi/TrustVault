const express = require('express');
const router = express.Router();
const { authenticateToken, authorizeRole } = require('../middleware/authMiddleware');

/**
 * Protected Routes
 * 
 * These routes demonstrate the authorization layer in action.
 * All routes require valid JWT tokens.
 */

/**
 * GET /api/protected
 * Basic protected route - requires authentication
 */
router.get('/', authenticateToken, (req, res) => {
  res.json({
    success: true,
    message: '🎉 Authorization successful! You have access to this protected resource.',
    data: {
      user: {
        userId: req.user.userId,
        email: req.user.email,
        role: req.user.role
      },
      accessedAt: new Date().toISOString(),
      securityLayers: {
        authentication: 'JWT Token Verified',
        authorization: 'Access Granted'
      }
    }
  });
});

/**
 * GET /api/protected/admin
 * Admin-only route - requires admin role
 */
router.get('/admin', authenticateToken, authorizeRole(['admin']), (req, res) => {
  res.json({
    success: true,
    message: '👑 Admin access granted!',
    data: {
      user: req.user,
      accessedAt: new Date().toISOString()
    }
  });
});

/**
 * GET /api/protected/profile
 * User profile route
 */
router.get('/profile', authenticateToken, (req, res) => {
  res.json({
    success: true,
    message: 'Profile accessed successfully',
    data: {
      userId: req.user.userId,
      email: req.user.email,
      role: req.user.role,
      accessedAt: new Date().toISOString()
    }
  });
});

module.exports = router;