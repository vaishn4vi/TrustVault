const express = require('express');
const router = express.Router();
const dataController = require('../controllers/dataController');
const { authenticateToken } = require('../middleware/authMiddleware');

/**
 * Data Routes
 * 
 * All routes are protected and require JWT authentication.
 * These routes handle encrypted data storage and retrieval.
 */

// All data routes require authentication
router.use(authenticateToken);

/**
 * POST /api/data
 * Store encrypted data
 */
router.post('/', dataController.storeEncryptedData);

/**
 * GET /api/data
 * Get all encrypted data for authenticated user
 */
router.get('/', dataController.getEncryptedData);

/**
 * GET /api/data/:id
 * Get specific encrypted data by ID
 */
router.get('/:id', dataController.getEncryptedDataById);

/**
 * POST /api/data/decrypt/:id
 * Decrypt specific data (demonstration)
 */
router.post('/decrypt/:id', dataController.decryptData);

/**
 * DELETE /api/data/:id
 * Delete encrypted data
 */
router.delete('/:id', dataController.deleteEncryptedData);

module.exports = router;