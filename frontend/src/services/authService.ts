import { apiClient } from './apiClient';
import { UserProfile } from '../types';

export interface AuthResponse {
  token: string;
  user: UserProfile;
}

const setSession = (authData: AuthResponse): void => {
  localStorage.setItem('sentinel_auth_token', authData.token);
  localStorage.setItem('sentinel_auth_user', JSON.stringify(authData.user));
};

const clearSession = (): void => {
  localStorage.removeItem('sentinel_auth_token');
  localStorage.removeItem('sentinel_auth_user');
};

export const authService = {
  login: async (email: string, password: string): Promise<AuthResponse> => {
    const response = await apiClient.post<AuthResponse>('/api/auth/login', {
      email,
      password
    });

    const authData = response.data;
    if (!authData.token || !authData.user) {
      throw new Error('The authentication service returned an invalid session.');
    }

    setSession(authData);
    return authData;
  },

  register: async (payload: { name: string; email: string; password: string; organization?: string }): Promise<{ message: string }> => {
    const response = await apiClient.post<{ success: boolean; message: string }>('/api/auth/register', payload);
    return { message: response.data.message || 'Account created successfully.' };
  },

  logout: async (): Promise<void> => {
    const token = localStorage.getItem('sentinel_auth_token');

    try {
      if (token) {
        await apiClient.post('/api/auth/logout');
      }
    } finally {
      clearSession();
    }
  },

  getCurrentUser: (): UserProfile | null => {
    const token = localStorage.getItem('sentinel_auth_token');
    if (!token) return null;

    const storedUser = localStorage.getItem('sentinel_auth_user');
    if (storedUser) {
      try {
        return JSON.parse(storedUser) as UserProfile;
      } catch {
        localStorage.removeItem('sentinel_auth_user');
      }
    }

    return null;
  },

  isAuthenticated: (): boolean => {
    return !!localStorage.getItem('sentinel_auth_token');
  },

  restoreSession: async (): Promise<string | null> => {
    const token = localStorage.getItem('sentinel_auth_token');
    if (!token) {
      if (import.meta.env.VITE_DEMO_AUTO_LOGIN?.trim().toLowerCase() !== 'true') return null;
      try {
        const response = await apiClient.post<AuthResponse>('/api/auth/demo-session');
        if (!response.data.token || !response.data.user) {
          throw new Error('The demo authentication service returned an invalid session.');
        }
        setSession(response.data);
        return null;
      } catch (error) {
        const message = error instanceof Error ? error.message : 'Demo session could not be started.';
        return `Automatic demo sign-in failed. Sign in manually or check backend demo settings. (${message})`;
      }
    }
    try {
      const response = await apiClient.get<{ user: UserProfile }>('/api/auth/me');
      localStorage.setItem('sentinel_auth_user', JSON.stringify(response.data.user));
      return null;
    } catch (error) {
      clearSession();
      const message = error instanceof Error ? error.message : 'Session validation failed.';
      return `Your previous session could not be verified. Please sign in again. (${message})`;
    }
  }
};
