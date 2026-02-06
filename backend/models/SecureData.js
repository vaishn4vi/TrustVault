const mongoose = require('mongoose');

/**
 * SecureData Model
 * 
 * Stores encrypted data with all necessary decryption metadata:
 * - Encrypted content (AES-256-GCM)
 * - IV (Initialization Vector)
 * - Authentication tag
 * - Owner reference
 * - Encryption metadata
 */

const secureDataSchema = new mongoose.Schema({
  userId: {
    type: mongoose.Schema.Types.ObjectId,
    ref: 'User',
    required: true,
    index: true
  },
  title: {
    type: String,
    required: [true, 'Title is required'],
    trim: true
  },
  encryptedContent: {
    type: String,
    required: [true, 'Encrypted content is required'],
    description: 'AES-256-GCM encrypted data in hex format'
  },
  iv: {
    type: String,
    required: [true, 'IV is required'],
    description: 'Initialization Vector in hex format'
  },
  authTag: {
    type: String,
    required: [true, 'Authentication tag is required'],
    description: 'GCM authentication tag in hex format'
  },
  publicKey: {
    type: String,
    required: [true, 'Public key is required'],
    description: 'ECC public key used for this encryption session'
  },
  metadata: {
    algorithm: {
      type: String,
      default: 'aes-256-gcm'
    },
    keyExchange: {
      type: String,
      default: 'ecdh-secp256k1'
    },
    encryptedAt: {
      type: Date,
      default: Date.now
    }
  },
  category: {
    type: String,
    default: 'general',
    trim: true
  },
  isActive: {
    type: Boolean,
    default: true
  }
}, {
  timestamps: true
});

// Indexes for efficient queries
secureDataSchema.index({ userId: 1, createdAt: -1 });
secureDataSchema.index({ userId: 1, category: 1 });

// Method to get decryptable data structure
secureDataSchema.methods.getEncryptedData = function() {
  return {
    id: this._id,
    title: this.title,
    encrypted: this.encryptedContent,
    iv: this.iv,
    tag: this.authTag,
    publicKey: this.publicKey,
    metadata: this.metadata,
    category: this.category,
    createdAt: this.createdAt
  };
};

module.exports = mongoose.model('SecureData', secureDataSchema);