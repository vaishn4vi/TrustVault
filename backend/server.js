const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const connectDB = require('./db');
require('dotenv').config();

// Import routes
const authRoutes = require('./routes/authRoutes');
const protectedRoutes = require('./routes/protectedRoutes');
const dataRoutes = require('./routes/dataRoutes');

const app = express();

// Security middleware
app.use(helmet());
app.use(cors({
  origin: process.env.FRONTEND_URL || 'http://localhost:3000',
  credentials: true
}));

// Body parser
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// Connect to MongoDB
connectDB();

// Health check
app.get('/api/health', (req, res) => {
  res.json({ 
    status: 'OK', 
    message: 'TrustVault1 Backend is running',
    timestamp: new Date().toISOString(),
    securityLayers: {
      ecc: 'Active',
      keyExchange: 'ECDH',
      encryption: 'AES-256-GCM',
      authentication: 'JWT + bcrypt',
      authorization: 'JWT Middleware'
    }
  });
});

// Routes
app.use('/api/auth', authRoutes);
app.use('/api/protected', protectedRoutes);
app.use('/api/data', dataRoutes);

// Error handling middleware
app.use((err, req, res, next) => {
  console.error('Error:', err.message);
  res.status(err.status || 500).json({
    success: false,
    message: err.message || 'Internal Server Error'
  });
});

// 404 handler
app.use((req, res) => {
  res.status(404).json({
    success: false,
    message: 'Route not found'
  });
});

const PORT = process.env.PORT || 5000;

app.listen(PORT, () => {
  console.log(`
╔════════════════════════════════════════════════════════════════╗
║                      🔐 TrustVault1 Backend                    ║
╠════════════════════════════════════════════════════════════════╣
║  Server running on port: ${PORT}                               ║
║  Environment: ${process.env.NODE_ENV || 'development'}         ║
║                                                                ║
║  SECURITY LAYERS ACTIVE:                                       ║
║  ✓ Layer 1: ECC (Elliptic Curve Cryptography)                 ║
║  ✓ Layer 2: ECDH Key Exchange                                 ║
║  ✓ Layer 3: AES-256-GCM Encryption                            ║
║  ✓ Layer 4: JWT Authentication                                ║
║  ✓ Layer 5: Authorization Middleware                          ║
╚════════════════════════════════════════════════════════════════╝
  `);
});

module.exports = app;