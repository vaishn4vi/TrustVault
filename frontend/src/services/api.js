const API_BASE_URL = 'http://localhost:5000/api';

/**
 * API Service
 * 
 * Handles all communication with the backend API
 */

class ApiService {
  // Get authorization header
  getAuthHeader() {
    const token = localStorage.getItem('token');
    return token ? { 'Authorization': `Bearer ${token}` } : {};
  }

  // Handle API response
  async handleResponse(response) {
    const data = await response.json();
    
    if (!response.ok) {
      throw new Error(data.message || 'API request failed');
    }
    
    return data;
  }

  // Register user
  async register(email, password) {
    const response = await fetch(`${API_BASE_URL}/auth/register`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ email, password }),
    });
    
    return this.handleResponse(response);
  }

  // Login user
  async login(email, password) {
    const response = await fetch(`${API_BASE_URL}/auth/login`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ email, password }),
    });
    
    return this.handleResponse(response);
  }

  // Get current user
  async getCurrentUser() {
    const response = await fetch(`${API_BASE_URL}/auth/me`, {
      headers: {
        ...this.getAuthHeader(),
      },
    });
    
    return this.handleResponse(response);
  }

  // Get protected resource (test authorization)
  async getProtectedResource() {
    const response = await fetch(`${API_BASE_URL}/protected`, {
      headers: {
        ...this.getAuthHeader(),
      },
    });
    
    return this.handleResponse(response);
  }

  // Store encrypted data
  async storeEncryptedData(title, data, category = 'general') {
    const response = await fetch(`${API_BASE_URL}/data`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...this.getAuthHeader(),
      },
      body: JSON.stringify({ title, data, category }),
    });
    
    return this.handleResponse(response);
  }

  // Get all encrypted data
  async getEncryptedData() {
    const response = await fetch(`${API_BASE_URL}/data`, {
      headers: {
        ...this.getAuthHeader(),
      },
    });
    
    return this.handleResponse(response);
  }

  // Get encrypted data by ID
  async getEncryptedDataById(id) {
    const response = await fetch(`${API_BASE_URL}/data/${id}`, {
      headers: {
        ...this.getAuthHeader(),
      },
    });
    
    return this.handleResponse(response);
  }

  // Delete encrypted data
  async deleteEncryptedData(id) {
    const response = await fetch(`${API_BASE_URL}/data/${id}`, {
      method: 'DELETE',
      headers: {
        ...this.getAuthHeader(),
      },
    });
    
    return this.handleResponse(response);
  }

  // Check backend health
  async checkHealth() {
    const response = await fetch(`${API_BASE_URL}/health`);
    return this.handleResponse(response);
  }
}

export default new ApiService();