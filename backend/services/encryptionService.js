const ecc = require('../security/ecc');
const keyExchange = require('../security/keyExchange');
const aes = require('../security/aes');

/**
 * Encryption Service
 * 
 * Orchestrates all security layers to provide end-to-end encryption:
 * 1. Generate ECC key pairs
 * 2. Perform ECDH key exchange
 * 3. Derive AES keys from shared secret
 * 4. Encrypt/decrypt data with AES-256-GCM
 */

class EncryptionService {
  /**
   * Initialize encryption with new key pair
   * @returns {Object} Server key pair
   */
  initializeKeys() {
    return ecc.generateKeyPair();
  }

  /**
   * Encrypt data using complete security pipeline
   * @param {string|Object} data - Data to encrypt
   * @param {string} clientPublicKey - Client's ECC public key (PEM)
   * @returns {Object} Encryption result with all metadata
   */
  encryptData(data, clientPublicKey) {
    try {
      console.log('\n╔════════════════════════════════════════════════════════════════╗');
      console.log('║              🔐 FULL ENCRYPTION PIPELINE STARTED               ║');
      console.log('╚════════════════════════════════════════════════════════════════╝\n');

      // LAYER 1: Generate server ECC key pair
      console.log('LAYER 1: Generating ECC Key Pair...');
      const serverKeys = ecc.generateKeyPair();

      // LAYER 2: Perform ECDH key exchange
      console.log('\nLAYER 2: Performing ECDH Key Exchange...');
      const aesKey = keyExchange.performKeyExchange(
        serverKeys.privateKey,
        clientPublicKey
      );

      // LAYER 3: Encrypt with AES-256-GCM
      console.log('LAYER 3: Encrypting with AES-256-GCM...');
      const encryptionResult = aes.encrypt(data, aesKey);

      console.log('\n╔════════════════════════════════════════════════════════════════╗');
      console.log('║              ✓ ENCRYPTION PIPELINE COMPLETED                   ║');
      console.log('╚════════════════════════════════════════════════════════════════╝\n');

      return {
        ...encryptionResult,
        serverPublicKey: serverKeys.publicKey,
        keyExchange: 'ecdh-secp256k1'
      };
    } catch (error) {
      console.error('\n✗ ENCRYPTION PIPELINE FAILED:', error.message);
      throw error;
    }
  }

  /**
   * Decrypt data using complete security pipeline
   * @param {Object} encryptedData - Encrypted data object
   * @param {string} serverPrivateKey - Server's private key (PEM)
   * @param {string} clientPublicKey - Client's public key (PEM)
   * @returns {string|Object} Decrypted data
   */
  decryptData(encryptedData, serverPrivateKey, clientPublicKey) {
    try {
      console.log('\n╔════════════════════════════════════════════════════════════════╗');
      console.log('║              🔓 FULL DECRYPTION PIPELINE STARTED               ║');
      console.log('╚════════════════════════════════════════════════════════════════╝\n');

      // LAYER 2: Perform ECDH key exchange (recreate shared secret)
      console.log('LAYER 2: Performing ECDH Key Exchange...');
      const aesKey = keyExchange.performKeyExchange(
        serverPrivateKey,
        clientPublicKey
      );

      // LAYER 3: Decrypt with AES-256-GCM
      console.log('LAYER 3: Decrypting with AES-256-GCM...');
      const decrypted = aes.decrypt(
        encryptedData.encrypted,
        aesKey,
        encryptedData.iv,
        encryptedData.tag
      );

      console.log('\n╔════════════════════════════════════════════════════════════════╗');
      console.log('║              ✓ DECRYPTION PIPELINE COMPLETED                   ║');
      console.log('╚════════════════════════════════════════════════════════════════╝\n');

      return decrypted;
    } catch (error) {
      console.error('\n✗ DECRYPTION PIPELINE FAILED:', error.message);
      throw error;
    }
  }

  /**
   * Validate encryption parameters
   * @param {Object} params - Encryption parameters
   * @returns {Object} Validation result
   */
  validateEncryptionParams(params) {
    const errors = [];

    if (!params.data) {
      errors.push('Data is required');
    }

    if (!params.publicKey) {
      errors.push('Public key is required');
    } else if (!ecc.isValidPublicKey(params.publicKey)) {
      errors.push('Invalid ECC public key format');
    }

    return {
      isValid: errors.length === 0,
      errors
    };
  }
}

module.exports = new EncryptionService();