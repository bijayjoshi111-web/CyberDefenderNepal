import axios from 'axios';

const API_BASE_URL = '/api/v1';
const TOKEN_KEY = 'cyberdefender_access_token';
const REFRESH_TOKEN_KEY = 'cyberdefender_refresh_token';

const api = axios.create({
  baseURL: API_BASE_URL,
  headers: {
    'Content-Type': 'application/json',
  },
});

// Add auth token to requests
api.interceptors.request.use(
  (config) => {
    const token = localStorage.getItem(TOKEN_KEY);
    if (token) {
      config.headers.Authorization = `Bearer ${token}`;
    }
    return config;
  },
  (error) => Promise.reject(error)
);

// Handle token refresh on 401 errors
api.interceptors.response.use(
  (response) => response,
  async (error) => {
    const originalRequest = error.config;

    if (error.response?.status === 401 && !originalRequest._retry) {
      originalRequest._retry = true;

      const refreshToken = localStorage.getItem(REFRESH_TOKEN_KEY);
      if (refreshToken) {
        try {
          const { data } = await axios.post(`${API_BASE_URL}/auth/refresh`, {
            refresh_token: refreshToken,
          });

          localStorage.setItem(TOKEN_KEY, data.access_token);
          localStorage.setItem(REFRESH_TOKEN_KEY, data.refresh_token);

          originalRequest.headers.Authorization = `Bearer ${data.access_token}`;
          return api(originalRequest);
        } catch {
          // Refresh failed, clear tokens and redirect to login
          localStorage.removeItem(TOKEN_KEY);
          localStorage.removeItem(REFRESH_TOKEN_KEY);
          localStorage.removeItem('cyberdefender_user');
          window.location.href = '/login';
        }
      } else {
        // No refresh token, redirect to login
        window.location.href = '/login';
      }
    }

    return Promise.reject(error);
  }
);

// Dashboard APIs
export const getDashboardSummary = async () => {
  const { data } = await api.get('/dashboard/summary');
  return data;
};

export const getRecentAlerts = async (params?: { severity?: string; limit?: number }) => {
  const { data } = await api.get('/dashboard/alerts', { params });
  return data;
};

export const getSecurityTrends = async (hours: number = 24) => {
  const { data } = await api.get('/dashboard/trends', { params: { hours } });
  return data;
};

// Network APIs
export const scanNetwork = async () => {
  const { data } = await api.get('/network/scan');
  return data;
};

export const getDiscoveredHosts = async () => {
  const { data } = await api.get('/network/hosts');
  return data;
};

export const getActiveConnections = async () => {
  const { data } = await api.get('/network/connections');
  return data;
};

export const getNetworkInterfaces = async () => {
  const { data } = await api.get('/network/interfaces');
  return data;
};

export const getTrafficStats = async (minutes: number = 5) => {
  const { data } = await api.get('/network/traffic/stats', { params: { minutes } });
  return data;
};

export const detectNetworkAnomalies = async () => {
  const { data } = await api.get('/network/anomalies');
  return data;
};

// Endpoint APIs
export const getEndpointInfo = async () => {
  const { data } = await api.get('/endpoint/info');
  return data;
};

export const getSecurityStatus = async () => {
  const { data } = await api.get('/endpoint/security');
  return data;
};

export const getRunningProcesses = async () => {
  const { data } = await api.get('/endpoint/processes');
  return data;
};

export const detectEndpointThreats = async () => {
  const { data } = await api.get('/endpoint/threats');
  return data;
};

export const getFullAssessment = async () => {
  const { data } = await api.get('/endpoint/assessment');
  return data;
};

// Email Security APIs
export const analyzeEmail = async (rawEmail: string) => {
  const { data } = await api.post('/email/analyze', { raw_email: rawEmail });
  return data;
};

// Threat Intelligence APIs
export const getThreatIntelStats = async () => {
  const { data } = await api.get('/threat-intel/stats');
  return data;
};

export const updateThreatFeeds = async () => {
  const { data } = await api.post('/threat-intel/update');
  return data;
};

export const checkIndicator = async (indicatorType: string, indicator: string) => {
  const { data } = await api.get(`/threat-intel/check/${indicatorType}/${indicator}`);
  return data;
};

export const addThreatIndicator = async (indicator: string, indicatorType: string, threatType?: string) => {
  const { data } = await api.post('/threat-intel/add', {
    indicator,
    indicator_type: indicatorType,
    threat_type: threatType || 'custom',
  });
  return data;
};

// Vulnerability APIs
export const runVulnerabilityScan = async () => {
  const { data } = await api.get('/vulnerability/scan');
  return data;
};

export const getInstalledSoftware = async () => {
  const { data } = await api.get('/vulnerability/software');
  return data;
};

// AI Detection APIs
export const analyzeUserBehavior = async (behaviorData: any) => {
  const { data } = await api.post('/ai/analyze/behavior', behaviorData);
  return data;
};

export const getAIThreatSummary = async (hours: number = 24) => {
  const { data } = await api.get('/ai/threats/summary', { params: { hours } });
  return data;
};

export const getThreatPredictions = async () => {
  const { data } = await api.get('/ai/predictions');
  return data;
};

export const getRiskForecast = async (days: number = 7) => {
  const { data } = await api.get('/ai/forecast', { params: { days } });
  return data;
};

export const detectAnomalies = async () => {
  const { data } = await api.get('/ai/anomalies');
  return data;
};

export const runPrediction = async (params: any = {}) => {
  const { data } = await api.post('/ai/predict', params);
  return data;
};

// Logging APIs
export const getSecurityEvents = async (params?: {
  start_time?: string;
  end_time?: string;
  category?: string;
  severity?: string;
  limit?: number;
}) => {
  const { data } = await api.get('/logs/events', { params });
  return data;
};

export const getLogStatistics = async (hours: number = 24) => {
  const { data } = await api.get('/logs/statistics', { params: { hours } });
  return data;
};

// Reports APIs
export const getExecutiveReport = async () => {
  const { data } = await api.get('/reports/executive');
  return data;
};

// Database APIs with pagination
export const getNetworkDevices = async (params?: {
  page?: number;
  per_page?: number;
  status?: string;
  device_type?: string;
  search?: string;
}) => {
  const { data } = await api.get('/db/network-devices', { params });
  return data;
};

export const getEndpoints = async (params?: {
  page?: number;
  per_page?: number;
  os_name?: string;
  search?: string;
}) => {
  const { data } = await api.get('/db/endpoints', { params });
  return data;
};

export const getAlertsDb = async (params?: {
  page?: number;
  per_page?: number;
  severity?: string;
  status?: string;
  alert_type?: string;
}) => {
  const { data } = await api.get('/db/alerts', { params });
  return data;
};

export const getVulnerabilitiesDb = async (params?: {
  page?: number;
  per_page?: number;
  severity?: string;
  patch_available?: boolean;
  is_exploited?: boolean;
}) => {
  const { data } = await api.get('/db/vulnerabilities', { params });
  return data;
};

export const getThreatIndicatorsDb = async (params?: {
  page?: number;
  per_page?: number;
  indicator_type?: string;
  is_active?: boolean;
  search?: string;
}) => {
  const { data } = await api.get('/db/threat-indicators', { params });
  return data;
};

export const getEmailThreatsDb = async (params?: {
  page?: number;
  per_page?: number;
  threat_type?: string;
}) => {
  const { data } = await api.get('/db/email-threats', { params });
  return data;
};

export const getMalwareDetectionsDb = async (params?: {
  page?: number;
  per_page?: number;
  malware_type?: string;
  is_resolved?: boolean;
}) => {
  const { data } = await api.get('/db/malware-detections', { params });
  return data;
};

export const getIncidentsDb = async (params?: {
  page?: number;
  per_page?: number;
  severity?: string;
  status?: string;
}) => {
  const { data } = await api.get('/db/incidents', { params });
  return data;
};

export const getAnomalyDetectionsDb = async (params?: {
  page?: number;
  per_page?: number;
  detection_type?: string;
  is_confirmed_threat?: boolean;
}) => {
  const { data } = await api.get('/db/anomaly-detections', { params });
  return data;
};

export const getDashboardSummaryDb = async () => {
  const { data } = await api.get('/db/dashboard/summary');
  return data;
};

// Export APIs
export const exportAlerts = async (params?: { severity?: string; status?: string }) => {
  const response = await api.get('/export/alerts', {
    params,
    responseType: 'blob',
  });
  return response.data;
};

export const exportVulnerabilities = async (params?: { severity?: string }) => {
  const response = await api.get('/export/vulnerabilities', {
    params,
    responseType: 'blob',
  });
  return response.data;
};

export const exportNetworkDevices = async () => {
  const response = await api.get('/export/network-devices', {
    responseType: 'blob',
  });
  return response.data;
};

export const exportFullReport = async () => {
  const response = await api.get('/export/report', {
    responseType: 'blob',
  });
  return response.data;
};

// Helper function to download a blob
export const downloadBlob = (blob: Blob, filename: string) => {
  const url = window.URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.setAttribute('download', filename);
  document.body.appendChild(link);
  link.click();
  link.remove();
  window.URL.revokeObjectURL(url);
};

// Settings APIs
export const getSettings = async () => {
  const { data } = await api.get('/settings');
  return data;
};

export const getSetting = async (key: string) => {
  const { data } = await api.get(`/settings/${key}`);
  return data;
};

export const updateSetting = async (key: string, value: any, description?: string) => {
  const { data } = await api.put(`/settings/${key}`, { value, description });
  return data;
};

export const updateSettingsBulk = async (settings: Record<string, any>) => {
  const { data } = await api.post('/settings/bulk', { settings });
  return data;
};

// Admin User Management APIs
export const getUsers = async (params?: { page?: number; per_page?: number }) => {
  const { data } = await api.get('/admin/users', { params });
  return data;
};

export const updateUserRole = async (userId: number, role: string) => {
  const { data } = await api.put(`/admin/users/${userId}/role`, null, {
    params: { role }
  });
  return data;
};

export const updateUserStatus = async (userId: number, isActive: boolean) => {
  const { data } = await api.put(`/admin/users/${userId}/status`, null, {
    params: { is_active: isActive }
  });
  return data;
};

// Notification APIs
export const testNotifications = async (channel: string = 'all') => {
  const { data } = await api.post('/notifications/test', { channel });
  return data;
};

export const sendAlertNotification = async (alertId: number) => {
  const { data } = await api.post(`/notifications/send-alert/${alertId}`);
  return data;
};

export const invalidateNotificationCache = async () => {
  const { data } = await api.post('/notifications/invalidate-cache');
  return data;
};

export const createAlert = async (alertData: {
  title: string;
  description?: string;
  alert_type?: string;
  severity?: string;
  source_ip?: string;
  target_ip?: string;
  send_notification?: boolean;
}) => {
  const { data } = await api.post('/alerts/create', alertData);
  return data;
};

export default api;
