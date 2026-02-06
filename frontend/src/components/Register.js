import React, { useState } from 'react';
import { useNavigate, Link } from 'react-router-dom';
import api from '../services/api';

function Register() {
  const navigate = useNavigate();
  const [formData, setFormData] = useState({
    email: '',
    password: '',
    confirmPassword: '',
  });
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const [showPrivateKey, setShowPrivateKey] = useState(false);
  const [privateKey, setPrivateKey] = useState('');

  const handleChange = (e) => {
    setFormData({
      ...formData,
      [e.target.name]: e.target.value,
    });
    setError('');
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    setLoading(true);
    setError('');

    // Validate passwords match
    if (formData.password !== formData.confirmPassword) {
      setError('Passwords do not match');
      setLoading(false);
      return;
    }

    // Validate password length
    if (formData.password.length < 6) {
      setError('Password must be at least 6 characters');
      setLoading(false);
      return;
    }

    try {
      const response = await api.register(formData.email, formData.password);
      
      if (response.success) {
        // Store token and user data
        localStorage.setItem('token', response.data.token);
        localStorage.setItem('user', JSON.stringify(response.data.user));
        
        // Store private key (in production, user should save this securely)
        if (response.data.privateKey) {
          setPrivateKey(response.data.privateKey);
          setShowPrivateKey(true);
        } else {
          navigate('/dashboard');
        }
      }
    } catch (err) {
      setError(err.message || 'Registration failed. Please try again.');
    } finally {
      setLoading(false);
    }
  };

  const handleContinue = () => {
    navigate('/dashboard');
  };

  if (showPrivateKey) {
    return (
      <div className="auth-container">
        <div className="auth-box">
          <div className="auth-header">
            <h1>🔐 TrustVault1</h1>
            <h2>Registration Successful!</h2>
          </div>

          <div className="private-key-display">
            <h3>⚠️ IMPORTANT: Save Your Private Key</h3>
            <p>
              Your ECC private key has been generated. This key is required for decryption.
              <strong> Save it securely - it will only be shown once!</strong>
            </p>
            
            <div className="key-box">
              <pre>{privateKey}</pre>
            </div>

            <div className="key-actions">
              <button 
                className="btn-secondary"
                onClick={() => {
                  navigator.clipboard.writeText(privateKey);
                  alert('Private key copied to clipboard!');
                }}
              >
                📋 Copy to Clipboard
              </button>
              
              <button 
                className="btn-primary"
                onClick={handleContinue}
              >
                I've Saved My Key - Continue
              </button>
            </div>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="auth-container">
      <div className="auth-box">
        <div className="auth-header">
          <h1>🔐 TrustVault1</h1>
          <h2>Register</h2>
          <p className="security-badge">Multi-Layer Security Architecture</p>
        </div>

        {error && <div className="error-message">{error}</div>}

        <form onSubmit={handleSubmit} className="auth-form">
          <div className="form-group">
            <label htmlFor="email">Email</label>
            <input
              type="email"
              id="email"
              name="email"
              value={formData.email}
              onChange={handleChange}
              required
              placeholder="Enter your email"
              autoComplete="email"
            />
          </div>

          <div className="form-group">
            <label htmlFor="password">Password</label>
            <input
              type="password"
              id="password"
              name="password"
              value={formData.password}
              onChange={handleChange}
              required
              placeholder="Enter your password (min 6 characters)"
              autoComplete="new-password"
            />
          </div>

          <div className="form-group">
            <label htmlFor="confirmPassword">Confirm Password</label>
            <input
              type="password"
              id="confirmPassword"
              name="confirmPassword"
              value={formData.confirmPassword}
              onChange={handleChange}
              required
              placeholder="Re-enter your password"
              autoComplete="new-password"
            />
          </div>

          <button type="submit" className="btn-primary" disabled={loading}>
            {loading ? 'Creating Account...' : 'Register'}
          </button>
        </form>

        <div className="auth-footer">
          <p>
            Already have an account? <Link to="/login">Login here</Link>
          </p>
        </div>

        <div className="security-layers">
          <h3>What You Get:</h3>
          <ul>
            <li>🔑 ECC Key Pair Generation</li>
            <li>🔐 Password Hashing (bcrypt)</li>
            <li>🎫 JWT Authentication Token</li>
            <li>🛡️ Secure Data Encryption</li>
            <li>✅ Protected API Access</li>
          </ul>
        </div>
      </div>
    </div>
  );
}

export default Register;