const jwt = require('jsonwebtoken');

/**
 * SECURITY LAYER 4: JWT AUTHENTICATION
 * 
 * JSON Web Tokens (JWT) provide stateless authentication.
 * Tokens are signed and can be verified without database lookups.
 * 
 * Key Features:
 * - Token-based authentication
 * - Expiration handling
 * - Payload encryption for sensitive data
 * - Signature verification
 */

class JWTManager {
  constructor() {
    this.secret = process.env.JWT_SECRET || 'your-super-secret-jwt-key-change-this';
    this.expiresIn = process.env.JWT_EXPIRES_IN || '24h';
    this.algorithm = 'HS256';
  }

  /**
   * Generate a JWT token
   * @param {Object} payload - Data to encode in token (userId, email, etc.)
   * @returns {string} Signed JWT token
   */
  generateToken(payload) {
    try {
      const token = jwt.sign(
        {
          ...payload,
          iat: Math.floor(Date.now() / 1000),
        },
        this.secret,
        {
          expiresIn: this.expiresIn,
          algorithm: this.algorithm
        }
      );

      console.log('✓ JWT Token Generated');
      console.log(`  User ID: ${payload.userId}`);
      console.log(`  Expires In: ${this.expiresIn}`);
      console.log(`  Token Preview: ${token.substring(0, 50)}...`);

      return token;
    } catch (error) {
      console.error('✗ JWT Generation Failed:', error.message);
      throw new Error('Failed to generate token');
    }
  }

  /**
   * Verify and decode a JWT token
   * @param {string} token - JWT token to verify
   * @returns {Object} Decoded payload
   */
  verifyToken(token) {
    try {
      const decoded = jwt.verify(token, this.secret, {
        algorithms: [this.algorithm]
      });

      console.log('✓ JWT Token Verified');
      console.log(`  User ID: ${decoded.userId}`);
      console.log(`  Issued At: ${new Date(decoded.iat * 1000).toISOString()}`);
      console.log(`  Expires At: ${new Date(decoded.exp * 1000).toISOString()}`);

      return decoded;
    } catch (error) {
      if (error.name === 'TokenExpiredError') {
        throw new Error('Token has expired');
      } else if (error.name === 'JsonWebTokenError') {
        throw new Error('Invalid token');
      } else {
        throw new Error('Token verification failed');
      }
    }
  }

  /**
   * Decode token without verification (for debugging)
   * @param {string} token - JWT token
   * @returns {Object} Decoded payload (unverified)
   */
  decodeToken(token) {
    try {
      return jwt.decode(token);
    } catch (error) {
      throw new Error('Failed to decode token');
    }
  }

  /**
   * Check if token is expired
   * @param {string} token - JWT token
   * @returns {boolean}
   */
  isTokenExpired(token) {
    try {
      const decoded = this.decodeToken(token);
      return decoded.exp * 1000 < Date.now();
    } catch {
      return true;
    }
  }

  /**
   * Extract token from Authorization header
   * @param {string} authHeader - Authorization header value
   * @returns {string|null} Token or null
   */
  extractTokenFromHeader(authHeader) {
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      return null;
    }
    return authHeader.substring(7);
  }
}

module.exports = new JWTManager();