const express = require('express');
const router = express.Router();
const authController = require('../controllers/authController');
const { authenticateToken } = require('../middleware/authMiddleware');

/**
 * Authentication Routes
 * 
 * PUBLIC ROUTES:
 * - POST /api/auth/register - Register new user
 * - POST /api/auth/login - Login user
 * 
 * PROTECTED ROUTES:
 * - GET /api/auth/me - Get current user info
 */

// Public routes
router.post('/register', authController.register);
router.post('/login', authController.login);

// Protected routes
router.get('/me', authenticateToken, authController.getCurrentUser);

module.exports = router;