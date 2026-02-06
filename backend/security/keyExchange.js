const crypto = require('crypto');

/**
 * SECURITY LAYER 2: ECDH KEY EXCHANGE
 * 
 * Elliptic Curve Diffie-Hellman (ECDH) allows two parties to establish
 * a shared secret over an insecure channel without exchanging the secret itself.
 * 
 * How it works:
 * 1. Server generates ECC key pair (serverPrivate, serverPublic)
 * 2. Client generates ECC key pair (clientPrivate, clientPublic)
 * 3. Server computes: sharedSecret = ECDH(serverPrivate, clientPublic)
 * 4. Client computes: sharedSecret = ECDH(clientPrivate, serverPublic)
 * 5. Both parties now have the SAME shared secret without ever transmitting it
 * 
 * This shared secret becomes the source for AES encryption keys.
 */

class ECDHKeyExchange {
  constructor() {
    this.curve = 'secp256k1';
  }

  /**
   * Compute shared secret using ECDH
   * @param {string} privateKey - Your private key (PEM format)
   * @param {string} publicKey - Other party's public key (PEM format)
   * @returns {Buffer} Shared secret
   */
  computeSharedSecret(privateKey, publicKey) {
    try {
      // Create ECDH instance
      const ecdh = crypto.createECDH(this.curve);
      
      // Load private key
      const privateKeyObject = crypto.createPrivateKey(privateKey);
      const privateKeyBuffer = privateKeyObject.export({
        type: 'sec1',
        format: 'der'
      });
      
      // Set private key (skip first byte which is version)
      ecdh.setPrivateKey(privateKeyBuffer.slice(-32));
      
      // Load public key
      const publicKeyObject = crypto.createPublicKey(publicKey);
      const publicKeyBuffer = publicKeyObject.export({
        type: 'spki',
        format: 'der'
      });
      
      // Compute shared secret
      const sharedSecret = ecdh.computeSecret(publicKeyBuffer.slice(-65));
      
      console.log('✓ ECDH Shared Secret Computed');
      console.log(`  Shared Secret Length: ${sharedSecret.length} bytes`);
      console.log(`  Shared Secret (hex): ${sharedSecret.toString('hex').substring(0, 32)}...`);
      
      return sharedSecret;
    } catch (error) {
      console.error('✗ ECDH Computation Failed:', error.message);
      throw new Error('Failed to compute shared secret');
    }
  }

  /**
   * Derive AES key from shared secret using HKDF
   * @param {Buffer} sharedSecret - The ECDH shared secret
   * @param {string} salt - Optional salt for key derivation
   * @returns {Buffer} 32-byte AES-256 key
   */
  deriveAESKey(sharedSecret, salt = 'trustvault1-salt') {
    try {
      // Use HKDF (HMAC-based Key Derivation Function) to derive AES key
      const key = crypto.hkdfSync(
        'sha256',           // Hash algorithm
        sharedSecret,       // Input key material (IKM)
        salt,              // Salt
        'aes-256-key',     // Info/context
        32                 // Output key length (256 bits = 32 bytes)
      );

      console.log('✓ AES Key Derived from Shared Secret');
      console.log(`  AES Key Length: ${key.length} bytes (${key.length * 8} bits)`);
      console.log(`  Derivation Method: HKDF-SHA256`);
      
      return key;
    } catch (error) {
      console.error('✗ Key Derivation Failed:', error.message);
      throw new Error('Failed to derive AES key');
    }
  }

  /**
   * Complete key exchange process
   * @param {string} serverPrivateKey - Server's private key
   * @param {string} clientPublicKey - Client's public key
   * @returns {Buffer} Derived AES-256 key
   */
  performKeyExchange(serverPrivateKey, clientPublicKey) {
    console.log('\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
    console.log('🔐 ECDH KEY EXCHANGE INITIATED');
    console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
    
    // Step 1: Compute shared secret
    const sharedSecret = this.computeSharedSecret(serverPrivateKey, clientPublicKey);
    
    // Step 2: Derive AES key from shared secret
    const aesKey = this.deriveAESKey(sharedSecret);
    
    console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
    console.log('✓ KEY EXCHANGE COMPLETE');
    console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n');
    
    return aesKey;
  }
}

module.exports = new ECDHKeyExchange();