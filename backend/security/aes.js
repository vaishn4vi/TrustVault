const crypto = require('crypto');

/**
 * SECURITY LAYER 3: AES-256-GCM ENCRYPTION
 * 
 * AES-256-GCM (Advanced Encryption Standard - Galois/Counter Mode)
 * provides both confidentiality and authenticity.
 * 
 * Key Features:
 * - 256-bit key length (derived from ECDH shared secret)
 * - GCM mode provides authenticated encryption
 * - Protects against tampering with authentication tags
 * - Random IV (Initialization Vector) for each encryption
 * 
 * The AES key MUST come from the ECDH key exchange layer.
 */

class AESEncryption {
  constructor() {
    this.algorithm = 'aes-256-gcm';
    this.ivLength = 12; // 96 bits (recommended for GCM)
    this.tagLength = 16; // 128 bits authentication tag
  }

  /**
   * Encrypt data using AES-256-GCM
   * @param {string|Object} data - Data to encrypt
   * @param {Buffer} aesKey - 32-byte AES key from ECDH
   * @returns {Object} { encrypted, iv, tag, timestamp }
   */
  encrypt(data, aesKey) {
    try {
      // Validate AES key
      if (!Buffer.isBuffer(aesKey) || aesKey.length !== 32) {
        throw new Error('Invalid AES key: must be 32-byte Buffer');
      }

      // Convert data to string if object
      const plaintext = typeof data === 'object' ? JSON.stringify(data) : String(data);

      // Generate random IV
      const iv = crypto.randomBytes(this.ivLength);

      // Create cipher
      const cipher = crypto.createCipheriv(this.algorithm, aesKey, iv);

      // Encrypt data
      let encrypted = cipher.update(plaintext, 'utf8', 'hex');
      encrypted += cipher.final('hex');

      // Get authentication tag
      const tag = cipher.getAuthTag();

      console.log('✓ Data Encrypted with AES-256-GCM');
      console.log(`  Plaintext Length: ${plaintext.length} bytes`);
      console.log(`  Encrypted Length: ${encrypted.length / 2} bytes`);
      console.log(`  IV: ${iv.toString('hex')}`);
      console.log(`  Auth Tag: ${tag.toString('hex')}`);

      return {
        encrypted,
        iv: iv.toString('hex'),
        tag: tag.toString('hex'),
        algorithm: this.algorithm,
        timestamp: new Date().toISOString()
      };
    } catch (error) {
      console.error('✗ Encryption Failed:', error.message);
      throw new Error(`Encryption failed: ${error.message}`);
    }
  }

  /**
   * Decrypt data using AES-256-GCM
   * @param {string} encrypted - Hex-encoded encrypted data
   * @param {Buffer} aesKey - 32-byte AES key from ECDH
   * @param {string} ivHex - Hex-encoded IV
   * @param {string} tagHex - Hex-encoded authentication tag
   * @returns {string|Object} Decrypted data
   */
  decrypt(encrypted, aesKey, ivHex, tagHex) {
    try {
      // Validate AES key
      if (!Buffer.isBuffer(aesKey) || aesKey.length !== 32) {
        throw new Error('Invalid AES key: must be 32-byte Buffer');
      }

      // Convert hex strings to buffers
      const iv = Buffer.from(ivHex, 'hex');
      const tag = Buffer.from(tagHex, 'hex');

      // Create decipher
      const decipher = crypto.createDecipheriv(this.algorithm, aesKey, iv);
      decipher.setAuthTag(tag);

      // Decrypt data
      let decrypted = decipher.update(encrypted, 'hex', 'utf8');
      decrypted += decipher.final('utf8');

      console.log('✓ Data Decrypted with AES-256-GCM');
      console.log(`  Decrypted Length: ${decrypted.length} bytes`);

      // Try to parse as JSON, return as-is if not valid JSON
      try {
        return JSON.parse(decrypted);
      } catch {
        return decrypted;
      }
    } catch (error) {
      console.error('✗ Decryption Failed:', error.message);
      throw new Error(`Decryption failed: ${error.message}`);
    }
  }

  /**
   * Encrypt data with automatic key derivation from shared secret
   * @param {string|Object} data - Data to encrypt
   * @param {Buffer} sharedSecret - ECDH shared secret
   * @returns {Object} Encryption result with metadata
   */
  encryptWithSharedSecret(data, sharedSecret) {
    const keyExchange = require('./keyExchange');
    const aesKey = keyExchange.deriveAESKey(sharedSecret);
    return this.encrypt(data, aesKey);
  }

  /**
   * Decrypt data with automatic key derivation from shared secret
   * @param {string} encrypted - Encrypted data
   * @param {Buffer} sharedSecret - ECDH shared secret
   * @param {string} ivHex - IV in hex
   * @param {string} tagHex - Auth tag in hex
   * @returns {string|Object} Decrypted data
   */
  decryptWithSharedSecret(encrypted, sharedSecret, ivHex, tagHex) {
    const keyExchange = require('./keyExchange');
    const aesKey = keyExchange.deriveAESKey(sharedSecret);
    return this.decrypt(encrypted, aesKey, ivHex, tagHex);
  }
}

module.exports = new AESEncryption();