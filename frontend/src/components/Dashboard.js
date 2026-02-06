import React, { useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import api from '../services/api';

function Dashboard() {
  const navigate = useNavigate();
  const [user, setUser] = useState(null);
  const [protectedData, setProtectedData] = useState(null);
  const [encryptedDataList, setEncryptedDataList] = useState([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [success, setSuccess] = useState('');

  // Form state for encrypting data
  const [formData, setFormData] = useState({
    title: '',
    data: '',
    category: 'general',
  });

  useEffect(() => {
    loadUserData();
    loadEncryptedData();
  }, []);

  const loadUserData = () => {
    const userData = localStorage.getItem('user');
    if (userData) {
      setUser(JSON.parse(userData));
    }
  };

  const loadEncryptedData = async () => {
    try {
      const response = await api.getEncryptedData();
      if (response.success) {
        setEncryptedDataList(response.data);
      }
    } catch (err) {
      console.error('Failed to load encrypted data:', err);
    }
  };

  const handleLogout = () => {
    localStorage.removeItem('token');
    localStorage.removeItem('user');
    navigate('/login');
  };

  const testProtectedRoute = async () => {
    setLoading(true);
    setError('');
    setSuccess('');

    try {
      const response = await api.getProtectedResource();
      if (response.success) {
        setProtectedData(response.data);
        setSuccess('✓ Protected route accessed successfully!');
      }
    } catch (err) {
      setError(err.message || 'Failed to access protected resource');
    } finally {
      setLoading(false);
    }
  };

  const handleFormChange = (e) => {
    setFormData({
      ...formData,
      [e.target.name]: e.target.value,
    });
  };

  const handleSubmitEncryptedData = async (e) => {
    e.preventDefault();
    setLoading(true);
    setError('');
    setSuccess('');

    try {
      const response = await api.storeEncryptedData(
        formData.title,
        formData.data,
        formData.category
      );

      if (response.success) {
        setSuccess('✓ Data encrypted and stored successfully!');
        setFormData({ title: '', data: '', category: 'general' });
        loadEncryptedData(); // Reload the list
      }
    } catch (err) {
      setError(err.message || 'Failed to store encrypted data');
    } finally {
      setLoading(false);
    }
  };

  const handleDeleteData = async (id) => {
    if (!window.confirm('Are you sure you want to delete this encrypted data?')) {
      return;
    }

    try {
      const response = await api.deleteEncryptedData(id);
      if (response.success) {
        setSuccess('✓ Data deleted successfully!');
        loadEncryptedData();
      }
    } catch (err) {
      setError(err.message || 'Failed to delete data');
    }
  };

  return (
    <div className="dashboard-container">
      <header className="dashboard-header">
        <div className="header-content">
          <h1>🔐 TrustVault1 Dashboard</h1>
          <div className="user-info">
            <span>👤 {user?.email}</span>
            <button onClick={handleLogout} className="btn-logout">
              Logout
            </button>
          </div>
        </div>
      </header>

      <div className="dashboard-content">
        {error && <div className="error-message">{error}</div>}
        {success && <div className="success-message">{success}</div>}

        {/* Security Layers Status */}
        <section className="card">
          <h2>🛡️ Security Layers Status</h2>
          <div className="security-status">
            <div className="status-item">
              <span className="status-icon">✓</span>
              <div>
                <strong>Layer 1: ECC</strong>
                <p>Elliptic Curve Cryptography Active</p>
              </div>
            </div>
            <div className="status-item">
              <span className="status-icon">✓</span>
              <div>
                <strong>Layer 2: ECDH</strong>
                <p>Key Exchange Protocol Ready</p>
              </div>
            </div>
            <div className="status-item">
              <span className="status-icon">✓</span>
              <div>
                <strong>Layer 3: AES-256-GCM</strong>
                <p>Encryption Engine Ready</p>
              </div>
            </div>
            <div className="status-item">
              <span className="status-icon">✓</span>
              <div>
                <strong>Layer 4: JWT</strong>
                <p>Authenticated Session Active</p>
              </div>
            </div>
            <div className="status-item">
              <span className="status-icon">✓</span>
              <div>
                <strong>Layer 5: Authorization</strong>
                <p>Access Control Enabled</p>
              </div>
            </div>
          </div>
        </section>

        {/* User Profile */}
        <section className="card">
          <h2>👤 User Profile</h2>
          <div className="profile-info">
            <p><strong>Email:</strong> {user?.email}</p>
            <p><strong>User ID:</strong> {user?.id}</p>
            <p><strong>Role:</strong> {user?.role}</p>
            <p><strong>Public Key:</strong> <span className="key-preview">{user?.publicKey?.substring(0, 50)}...</span></p>
          </div>
        </section>

        {/* Test Protected Route */}
        <section className="card">
          <h2>🔒 Test Authorization Layer</h2>
          <p>Click the button below to test the JWT authorization middleware on a protected route.</p>
          
          <button 
            onClick={testProtectedRoute} 
            className="btn-primary"
            disabled={loading}
          >
            {loading ? 'Testing...' : 'Access Protected Route'}
          </button>

          {protectedData && (
            <div className="protected-data-result">
              <h3>✓ Authorization Successful!</h3>
              <pre>{JSON.stringify(protectedData, null, 2)}</pre>
            </div>
          )}
        </section>

        {/* Encrypt Data Form */}
        <section className="card">
          <h2>🔐 Encrypt and Store Data</h2>
          <p>Submit data to be encrypted using the complete 5-layer security pipeline before storage in MongoDB.</p>
          
          <form onSubmit={handleSubmitEncryptedData} className="encrypt-form">
            <div className="form-group">
              <label htmlFor="title">Title</label>
              <input
                type="text"
                id="title"
                name="title"
                value={formData.title}
                onChange={handleFormChange}
                required
                placeholder="Enter a title for this data"
              />
            </div>

            <div className="form-group">
              <label htmlFor="category">Category</label>
              <select
                id="category"
                name="category"
                value={formData.category}
                onChange={handleFormChange}
              >
                <option value="general">General</option>
                <option value="personal">Personal</option>
                <option value="financial">Financial</option>
                <option value="medical">Medical</option>
                <option value="other">Other</option>
              </select>
            </div>

            <div className="form-group">
              <label htmlFor="data">Data to Encrypt</label>
              <textarea
                id="data"
                name="data"
                value={formData.data}
                onChange={handleFormChange}
                required
                placeholder="Enter sensitive data to encrypt..."
                rows="4"
              />
            </div>

            <button type="submit" className="btn-primary" disabled={loading}>
              {loading ? 'Encrypting...' : '🔐 Encrypt and Store'}
            </button>
          </form>
        </section>

        {/* Encrypted Data List */}
        <section className="card">
          <h2>📦 Your Encrypted Data</h2>
          <p>All data stored with AES-256-GCM encryption derived from ECDH key exchange.</p>
          
          {encryptedDataList.length === 0 ? (
            <p className="no-data">No encrypted data yet. Submit the form above to store your first encrypted record.</p>
          ) : (
            <div className="data-list">
              {encryptedDataList.map((item) => (
                <div key={item.id} className="data-item">
                  <div className="data-header">
                    <h3>{item.title}</h3>
                    <span className="category-badge">{item.category}</span>
                  </div>
                  <div className="data-meta">
                    <p><strong>Created:</strong> {new Date(item.createdAt).toLocaleString()}</p>
                    <p><strong>Algorithm:</strong> {item.metadata?.algorithm}</p>
                    <p><strong>Key Exchange:</strong> {item.metadata?.keyExchange}</p>
                  </div>
                  <button 
                    onClick={() => handleDeleteData(item.id)}
                    className="btn-delete"
                  >
                    🗑️ Delete
                  </button>
                </div>
              ))}
            </div>
          )}
        </section>

        {/* Architecture Info */}
        <section className="card info-card">
          <h2>ℹ️ Architecture Information</h2>
          <div className="architecture-info">
            <h3>How the 5-Layer Security Works:</h3>
            <ol>
              <li>
                <strong>Layer 1 - ECC:</strong> Your account has an ECC key pair (secp256k1 curve) generated at registration.
              </li>
              <li>
                <strong>Layer 2 - ECDH:</strong> When you submit data, a temporary server key pair is created and ECDH computes a shared secret between your public key and the server's private key.
              </li>
              <li>
                <strong>Layer 3 - AES-256-GCM:</strong> The shared secret is used to derive an AES-256 key via HKDF. Your data is encrypted with this key using GCM mode (authenticated encryption).
              </li>
              <li>
                <strong>Layer 4 - JWT:</strong> Your session is authenticated using a JWT token, which is verified on every protected API request.
              </li>
              <li>
                <strong>Layer 5 - Authorization:</strong> Middleware checks your JWT and enforces access control on all protected routes and data operations.
              </li>
            </ol>
          </div>
        </section>
      </div>
    </div>
  );
}

export default Dashboard;