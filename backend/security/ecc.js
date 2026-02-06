const crypto = require('crypto');

/**
 * SECURITY LAYER 1: ELLIPTIC CURVE CRYPTOGRAPHY (ECC)
 * 
 * This module handles ECC key pair generation using the secp256k1 curve.
 * ECC provides strong security with smaller key sizes compared to RSA.
 * 
 * Key Features:
 * - Uses secp256k1 curve (same as Bitcoin/Ethereum)
 * - Generates public/private key pairs
 * - Foundation for ECDH key exchange
 */

class ECCKeyManager {
  constructor() {
    this.curve = 'secp256k1'; // Elliptic curve standard
  }

  /**
   * Generate a new ECC key pair
   * @returns {Object} { privateKey: string, publicKey: string }
   */
  generateKeyPair() {
    try {
      const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', {
        namedCurve: this.curve,
        publicKeyEncoding: {
          type: 'spki',
          format: 'pem'
        },
        privateKeyEncoding: {
          type: 'pkcs8',
          format: 'pem'
        }
      });

      console.log('✓ ECC Key Pair Generated Successfully');
      console.log(`  Curve: ${this.curve}`);
      console.log(`  Private Key Length: ${privateKey.length} bytes`);
      console.log(`  Public Key Length: ${publicKey.length} bytes`);

      return {
        privateKey,
        publicKey,
        curve: this.curve,
        timestamp: new Date().toISOString()
      };
    } catch (error) {
      console.error('✗ ECC Key Generation Failed:', error.message);
      throw new Error('Failed to generate ECC key pair');
    }
  }

  /**
   * Get server's persistent key pair (for demonstration)
   * In production, this would be loaded from secure storage
   */
  getServerKeyPair() {
    // For demonstration, generate a new pair each time
    // In production, this should be stored securely and loaded
    return this.generateKeyPair();
  }

  /**
   * Validate an ECC public key
   * @param {string} publicKey - PEM formatted public key
   * @returns {boolean}
   */
  isValidPublicKey(publicKey) {
    try {
      const keyObject = crypto.createPublicKey(publicKey);
      return keyObject.asymmetricKeyType === 'ec';
    } catch (error) {
      return false;
    }
  }
}

module.exports = new ECCKeyManager();