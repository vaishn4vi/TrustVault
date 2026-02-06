const bcrypt = require('bcryptjs');
const User = require('../models/User');
const jwtManager = require('../security/jwt');
const ecc = require('../security/ecc');

/**
 * Authentication Controller
 * 
 * Handles user registration and login with:
 * - Password hashing (bcryptjs)
 * - JWT token generation
 * - ECC key pair generation for users
 */

/**
 * Register a new user
 * POST /api/auth/register
 */
const register = async (req, res) => {
  try {
    const { email, password, role } = req.body;

    console.log('\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
    console.log('📝 USER REGISTRATION');
    console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');

    // Validate input
    if (!email || !password) {
      return res.status(400).json({
        success: false,
        message: 'Email and password are required'
      });
    }

    // Check if user already exists
    const existingUser = await User.findOne({ email: email.toLowerCase() });
    if (existingUser) {
      return res.status(400).json({
        success: false,
        message: 'User already exists with this email'
      });
    }

    // LAYER 4: Hash password with bcrypt
    console.log('🔒 Hashing password with bcrypt...');
    const salt = await bcrypt.genSalt(10);
    const hashedPassword = await bcrypt.hash(password, salt);
    console.log(`✓ Password hashed (salt rounds: 10)`);

    // LAYER 1: Generate ECC key pair for user
    console.log('\n🔐 Generating ECC key pair for user...');
    const userKeys = ecc.generateKeyPair();

    // Create user
    const user = new User({
      email: email.toLowerCase(),
      password: hashedPassword,
      publicKey: userKeys.publicKey,
      role: role || 'user'
    });

    await user.save();

    // Generate JWT token
    const token = jwtManager.generateToken({
      userId: user._id,
      email: user.email,
      role: user.role
    });

    console.log('✓ User registered successfully');
    console.log(`  Email: ${user.email}`);
    console.log(`  Role: ${user.role}`);
    console.log(`  User ID: ${user._id}`);
    console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n');

    res.status(201).json({
      success: true,
      message: 'User registered successfully',
      data: {
        user: {
          id: user._id,
          email: user.email,
          role: user.role,
          publicKey: user.publicKey,
          createdAt: user.createdAt
        },
        token,
        privateKey: userKeys.privateKey // Send private key ONCE (client should store securely)
      }
    });
  } catch (error) {
    console.error('✗ Registration failed:', error.message);
    res.status(500).json({
      success: false,
      message: 'Registration failed',
      error: error.message
    });
  }
};

/**
 * Login user
 * POST /api/auth/login
 */
const login = async (req, res) => {
  try {
    const { email, password } = req.body;

    console.log('\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
    console.log('🔑 USER LOGIN');
    console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');

    // Validate input
    if (!email || !password) {
      return res.status(400).json({
        success: false,
        message: 'Email and password are required'
      });
    }

    // Find user
    const user = await User.findOne({ email: email.toLowerCase() });
    if (!user) {
      return res.status(401).json({
        success: false,
        message: 'Invalid credentials'
      });
    }

    // LAYER 4: Verify password with bcrypt
    console.log('🔒 Verifying password...');
    const isPasswordValid = await bcrypt.compare(password, user.password);
    
    if (!isPasswordValid) {
      console.log('✗ Invalid password');
      return res.status(401).json({
        success: false,
        message: 'Invalid credentials'
      });
    }

    console.log('✓ Password verified');

    // Update last login
    user.lastLogin = new Date();
    await user.save();

    // Generate JWT token
    const token = jwtManager.generateToken({
      userId: user._id,
      email: user.email,
      role: user.role
    });

    console.log('✓ Login successful');
    console.log(`  Email: ${user.email}`);
    console.log(`  Last Login: ${user.lastLogin}`);
    console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n');

    res.json({
      success: true,
      message: 'Login successful',
      data: {
        user: {
          id: user._id,
          email: user.email,
          role: user.role,
          publicKey: user.publicKey,
          lastLogin: user.lastLogin
        },
        token
      }
    });
  } catch (error) {
    console.error('✗ Login failed:', error.message);
    res.status(500).json({
      success: false,
      message: 'Login failed',
      error: error.message
    });
  }
};

/**
 * Get current user info
 * GET /api/auth/me
 */
const getCurrentUser = async (req, res) => {
  try {
    const user = await User.findById(req.user.userId).select('-password');
    
    res.json({
      success: true,
      data: { user }
    });
  } catch (error) {
    res.status(500).json({
      success: false,
      message: 'Failed to get user info',
      error: error.message
    });
  }
};

module.exports = {
  register,
  login,
  getCurrentUser
};