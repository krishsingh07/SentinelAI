import axios from 'axios';

const BASE_URL = import.meta.env.VITE_API_BASE_URL || '';

export const apiClient = axios.create({
  baseURL: BASE_URL || undefined,
  timeout: 10000,
  headers: {
    'Content-Type': 'application/json',
    Accept: 'application/json',
  },
});

// Request interceptor to attach JWT token if present
apiClient.interceptors.request.use(
  (config) => {
    const token = localStorage.getItem('sentinel_auth_token');
    if (token) {
      config.headers.Authorization = `Bearer ${token}`;
    }
    const url = config.url || '';
    const demoFilterPath = /^\/api\/(analytics\/overview|targets|scans|findings|test-cases\/.+\/history|ml\/(status|history|predictions)|reports\/)/.test(url);
    if (config.method?.toLowerCase() === 'get' && demoFilterPath) {
      if (config.params instanceof URLSearchParams) {
        config.params.set('include_demo', String(localStorage.getItem('sentinel_include_demo') !== 'false'));
      } else {
        const currentParams = config.params ? config.params as Record<string, unknown> : {};
        config.params = {
          ...currentParams,
          include_demo: localStorage.getItem('sentinel_include_demo') !== 'false',
        };
      }
    }
    return config;
  },
  (error) => Promise.reject(error)
);

export const anonymousApiClient = axios.create({
  baseURL: BASE_URL || undefined,
  timeout: 10000,
  headers: {
    'Content-Type': 'application/json',
    Accept: 'application/json',
  },
});

// Response interceptor
apiClient.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response?.status === 401) {
      console.warn('[SentinelAPI] Authentication required for this request.');
    }
    return Promise.reject(error);
  }
);

export const checkBackendHealth = async (url: string = BASE_URL || ''): Promise<{ isOnline: boolean; latencyMs: number; message: string }> => {
  const startTime = Date.now();
  try {
    const normalizedUrl = url.trim().replace(/\/+$/, '');
    const apiPrefix = normalizedUrl.endsWith('/api') ? '' : '/api';
    const requestUrl = normalizedUrl ? `${normalizedUrl}${apiPrefix}/health` : '/api/health';
    const response = await axios.get(requestUrl, { timeout: 3000 });
    const latencyMs = Date.now() - startTime;
    return {
      isOnline: response.status === 200,
      latencyMs,
      message: 'SentinelAI FastAPI Backend Online & Operational'
    };
  } catch (error: any) {
    return {
      isOnline: false,
      latencyMs: Date.now() - startTime,
      message: error.message || 'Backend connection unreachable. Using local demo mode.'
    };
  }
};
