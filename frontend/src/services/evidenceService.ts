import { Evidence, EvidenceType } from '../types';
import { getStoredItem, setStoredItem, STORAGE_KEYS } from './storageService';
import { INITIAL_EVIDENCES } from '../data/mockData';

export const evidenceService = {
  getAll: async (): Promise<Evidence[]> => {
    return getStoredItem<Evidence[]>(STORAGE_KEYS.EVIDENCE, INITIAL_EVIDENCES);
  },

  getById: async (id: string): Promise<Evidence | undefined> => {
    const list = await evidenceService.getAll();
    return list.find((e) => e.id === id);
  },

  create: async (data: Omit<Evidence, 'id' | 'timestamp'>): Promise<Evidence> => {
    const list = await evidenceService.getAll();
    const newEvidence: Evidence = {
      ...data,
      id: `ev-${Date.now().toString().slice(-4)}`,
      timestamp: new Date().toISOString().replace('T', ' ').substring(0, 16)
    };
    const updated = [newEvidence, ...list];
    setStoredItem(STORAGE_KEYS.EVIDENCE, updated);
    return newEvidence;
  },

  delete: async (id: string): Promise<void> => {
    const list = await evidenceService.getAll();
    const updated = list.filter((e) => e.id !== id);
    setStoredItem(STORAGE_KEYS.EVIDENCE, updated);
  },

  processFileUpload: (file: File): Promise<{ contentPreview: string; type: EvidenceType; fileUrl?: string }> => {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();

      const isImage = file.type.startsWith('image/');
      
      if (isImage) {
        reader.onload = () => {
          const result = reader.result as string;
          resolve({
            contentPreview: `[Screenshot Image: ${file.name} - ${(file.size / 1024).toFixed(1)} KB]`,
            type: 'screenshot',
            fileUrl: result
          });
        };
        reader.onerror = () => reject(new Error('Failed to read image file'));
        reader.readAsDataURL(file);
      } else {
        reader.onload = () => {
          const text = reader.result as string;
          let inferredType: EvidenceType = 'assessment_note';
          if (file.name.endsWith('.har') || text.includes('"log": { "version":')) {
            inferredType = 'har_file';
          } else if (file.name.endsWith('.sh') || file.name.endsWith('.py') || text.includes('curl ') || text.includes('#!/')) {
            inferredType = 'reproduction_script';
          } else if (text.includes('HTTP/1.') || text.includes('HTTP/2') || text.includes('GET ') || text.includes('POST ')) {
            inferredType = 'http_log';
          }

          resolve({
            contentPreview: text.length > 5000 ? text.substring(0, 5000) + '\n... [truncated]' : text,
            type: inferredType
          });
        };
        reader.onerror = () => reject(new Error('Failed to read text file'));
        reader.readAsText(file);
      }
    });
  }
};
