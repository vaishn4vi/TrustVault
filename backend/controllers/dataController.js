const SecureData = require('../models/SecureData');
const User = require('../models/User');
const encryptionService = require('../services/encryptionService');
const ecc = require('../security/ecc');

/**
 * Data Controller
 * 
 * Handles encrypted data storage and retrieval using
 * the complete 5-layer security architecture.
 */

/**
 * Store encrypted data
 * POST /api/data
 */
const storeEncryptedData = async (req, res) => {
  try {
    const { title, data, category, clientPublicKey } = req.body;
    const userId = req.user.userId;

    console.log('\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
    console.log('💾 STORING ENCRYPTED DATA');
    console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
    console.log(`  User ID: ${userId}`);
    console.log(`  Title: ${title}`);
    console.log(`  Data length: ${data ? data.length : 0} chars`);

    // Validate input
    if (!title || !data) {
      return res.status(400).json({
        success: false,
        message: 'Title and data are required'
      });
    }

    // Use user's public key if client key not provided
    let publicKey = clientPublicKey;
    if (!publicKey) {
      console.log('  Fetching user public key from database...');
      const user = await User.findById(userId);
      
      if (!user) {
        console.error('✗ User not found');
        return res.status(404).json({
          success: false,
          message: 'User not found'
        });
      }
      
      publicKey = user.publicKey;
      console.log(`  Using user's stored public key`);
    }

    // Validate public key
    if (!publicKey) {
      console.error('✗ No public key available');
      return res.status(400).json({
        success: false,
        message: 'Public key not found. Please re-register your account.'
      });
    }

    if (!ecc.isValidPublicKey(publicKey)) {
      console.error('✗ Invalid public key format');
      return res.status(400).json({
        success: false,
        message: 'Invalid ECC public key format'
      });
    }

    console.log('✓ Public key validated');

    // Encrypt data using full security pipeline
    const encryptionResult = encryptionService.encryptData(data, publicKey);

    // Store in database
    const secureData = new SecureData({
      userId,
      title,
      encryptedContent: encryptionResult.encrypted,
      iv: encryptionResult.iv,
      authTag: encryptionResult.tag,
      publicKey: encryptionResult.serverPublicKey,
      category: category || 'general',
      metadata: {
        algorithm: encryptionResult.algorithm,
        keyExchange: encryptionResult.keyExchange,
        encryptedAt: new Date(encryptionResult.timestamp)
      }
    });

    await secureData.save();

    console.log('✓ Encrypted data stored successfully');
    console.log(`  Title: ${title}`);
    console.log(`  Category: ${category || 'general'}`);
    console.log(`  Document ID: ${secureData._id}`);
    console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n');

    res.status(201).json({
      success: true,
      message: 'Data encrypted and stored successfully',
      data: {
        id: secureData._id,
        title: secureData.title,
        category: secureData.category,
        metadata: secureData.metadata,
        createdAt: secureData.createdAt
      }
    });
  } catch (error) {
    console.error('✗ Failed to store encrypted data');
    console.error('  Error name:', error.name);
    console.error('  Error message:', error.message);
    console.error('  Stack trace:', error.stack);
    console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n');
    
    res.status(500).json({
      success: false,
      message: 'Failed to store encrypted data',
      error: error.message,
      details: process.env.NODE_ENV === 'development' ? error.stack : undefined
    });
  }
};

/**
 * Get all encrypted data for user
 * GET /api/data
 */
const getEncryptedData = async (req, res) => {
  try {
    const userId = req.user.userId;
    const { category } = req.query;

    const query = { userId, isActive: true };
    if (category) {
      query.category = category;
    }

    const dataList = await SecureData.find(query)
      .sort({ createdAt: -1 })
      .select('-__v');

    console.log(`✓ Retrieved ${dataList.length} encrypted records for user ${req.user.email}`);

    res.json({
      success: true,
      count: dataList.length,
      data: dataList.map(item => ({
        id: item._id,
        title: item.title,
        category: item.category,
        metadata: item.metadata,
        createdAt: item.createdAt
      }))
    });
  } catch (error) {
    console.error('✗ Failed to retrieve encrypted data:', error.message);
    res.status(500).json({
      success: false,
      message: 'Failed to retrieve encrypted data',
      error: error.message
    });
  }
};

/**
 * Get single encrypted data by ID
 * GET /api/data/:id
 */
const getEncryptedDataById = async (req, res) => {
  try {
    const { id } = req.params;
    const userId = req.user.userId;

    const secureData = await SecureData.findOne({ _id: id, userId });

    if (!secureData) {
      return res.status(404).json({
        success: false,
        message: 'Data not found'
      });
    }

    console.log(`✓ Retrieved encrypted data: ${secureData.title}`);

    res.json({
      success: true,
      data: secureData.getEncryptedData()
    });
  } catch (error) {
    console.error('✗ Failed to retrieve encrypted data:', error.message);
    res.status(500).json({
      success: false,
      message: 'Failed to retrieve encrypted data',
      error: error.message
    });
  }
};

/**
 * Decrypt data (demonstration endpoint)
 * POST /api/data/decrypt/:id
 */
const decryptData = async (req, res) => {
  try {
    const { id } = req.params;
    const { clientPrivateKey } = req.body;
    const userId = req.user.userId;

    if (!clientPrivateKey) {
      return res.status(400).json({
        success: false,
        message: 'Client private key is required for decryption'
      });
    }

    const secureData = await SecureData.findOne({ _id: id, userId });

    if (!secureData) {
      return res.status(404).json({
        success: false,
        message: 'Data not found'
      });
    }

    // Get user's public key
    const user = await User.findById(userId);

    // Decrypt using full security pipeline
    const decrypted = encryptionService.decryptData(
      {
        encrypted: secureData.encryptedContent,
        iv: secureData.iv,
        tag: secureData.authTag
      },
      secureData.publicKey.includes('PRIVATE') ? secureData.publicKey : clientPrivateKey,
      user.publicKey
    );

    console.log(`✓ Decrypted data: ${secureData.title}`);

    res.json({
      success: true,
      message: 'Data decrypted successfully',
      data: {
        title: secureData.title,
        decryptedContent: decrypted,
        metadata: secureData.metadata
      }
    });
  } catch (error) {
    console.error('✗ Failed to decrypt data:', error.message);
    res.status(500).json({
      success: false,
      message: 'Failed to decrypt data',
      error: error.message
    });
  }
};

/**
 * Delete encrypted data
 * DELETE /api/data/:id
 */
const deleteEncryptedData = async (req, res) => {
  try {
    const { id } = req.params;
    const userId = req.user.userId;

    const secureData = await SecureData.findOneAndDelete({ _id: id, userId });

    if (!secureData) {
      return res.status(404).json({
        success: false,
        message: 'Data not found'
      });
    }

    console.log(`✓ Deleted encrypted data: ${secureData.title}`);

    res.json({
      success: true,
      message: 'Data deleted successfully'
    });
  } catch (error) {
    console.error('✗ Failed to delete data:', error.message);
    res.status(500).json({
      success: false,
      message: 'Failed to delete data',
      error: error.message
    });
  }
};

module.exports = {
  storeEncryptedData,
  getEncryptedData,
  getEncryptedDataById,
  decryptData,
  deleteEncryptedData
};