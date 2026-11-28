import axios from 'axios';
import { apiClient } from './apiClient';

export function getApiErrorMessage(error: unknown): string {
  if (axios.isAxiosError(error)) {
    const detail = error.response?.data?.detail;
    if (typeof detail === 'string') return detail;
    if (error.response?.status === 503) return 'The API feature is not configured or available yet.';
    if (error.message === 'Network Error') return 'Cannot reach the FastAPI server. Start the project with npm run dev.';
    return error.message;
  }
  return error instanceof Error ? error.message : 'An unexpected error occurred.';
}

export async function downloadApiFile(url: string, filename: string): Promise<void> {
  const response = await apiClient.get(url, { responseType: 'blob' });
  const objectUrl = URL.createObjectURL(response.data);
  const link = document.createElement('a');
  link.href = objectUrl;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(objectUrl);
}
