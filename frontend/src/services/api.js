import axios from 'axios';

/*
 * Central API client communicating directly with the C (Mongoose) backend.
 * Uses HttpOnly session cookies via `withCredentials: true` — no tokens
 * or passwords are ever stored in localStorage.
 */
const api = axios.create({
  baseURL: import.meta.env.VITE_API_BASE_URL || '/api',
  withCredentials: true,
  headers: {
    'Content-Type': 'application/json',
  },
  timeout: 15000,
});

export function extractErrorMessage(err, fallback = 'Something went wrong. Please try again.') {
  if (err?.response?.data?.error) {
    return err.response.data.error;
  }
  if (err?.code === 'ERR_NETWORK') {
    return 'Cannot connect to the SecureAuth C backend server. Make sure it is running on port 8080.';
  }
  return err?.message || fallback;
}

export const authApi = {
  health: () => api.get('/health'),
  register: (payload) => api.post('/auth/register', payload),
  login: (payload) => api.post('/auth/login', payload),
  logout: () => api.post('/auth/logout'),
  logoutAll: () => api.post('/auth/logout-all'),
  me: () => api.get('/auth/me'),
  changePassword: (payload) => api.post('/auth/change-password', payload),
};

export const userApi = {
  profile: () => api.get('/user/profile'),
  securityStatus: () => api.get('/user/security-status'),
  loginHistory: (params) => api.get('/user/login-history', { params }),
};

export const adminApi = {
  dashboard: () => api.get('/admin/dashboard'),
  users: (search = '') => api.get('/admin/users', { params: { search } }),
  loginActivity: (params) => api.get('/admin/login-activity', { params }),
  lockedAccounts: () => api.get('/admin/locked-accounts'),
  unlockAccount: (userId) => api.post('/admin/unlock-account', { userId }),
  exportReportCsv: () =>
    api.get('/admin/export-report', {
      responseType: 'blob',
    }),
};

export default api;
