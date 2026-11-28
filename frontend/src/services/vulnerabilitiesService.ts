import { Vulnerability, VulnerabilityStatus, ReproducibilityStatus, ValidationStatus } from '../types';
import { getStoredItem, setStoredItem, STORAGE_KEYS } from './storageService';
import { INITIAL_VULNERABILITIES } from '../data/mockData';

export const vulnerabilitiesService = {
  getAll: async (): Promise<Vulnerability[]> => {
    return getStoredItem<Vulnerability[]>(STORAGE_KEYS.VULNERABILITIES, INITIAL_VULNERABILITIES);
  },

  getById: async (id: string): Promise<Vulnerability | undefined> => {
    const list = await vulnerabilitiesService.getAll();
    return list.find((v) => v.id === id);
  },

  create: async (data: Omit<Vulnerability, 'id' | 'discoveryDate' | 'evidenceCount'>): Promise<Vulnerability> => {
    const list = await vulnerabilitiesService.getAll();
    const newVuln: Vulnerability = {
      ...data,
      id: `vuln-${Date.now().toString().slice(-4)}`,
      discoveryDate: new Date().toISOString().split('T')[0],
      evidenceCount: 0
    };
    const updated = [newVuln, ...list];
    setStoredItem(STORAGE_KEYS.VULNERABILITIES, updated);
    return newVuln;
  },

  update: async (id: string, updates: Partial<Vulnerability>): Promise<Vulnerability> => {
    const list = await vulnerabilitiesService.getAll();
    const index = list.findIndex((v) => v.id === id);
    if (index === -1) {
      throw new Error(`Vulnerability with ID ${id} not found.`);
    }
    const updatedVuln = { ...list[index], ...updates };
    list[index] = updatedVuln;
    setStoredItem(STORAGE_KEYS.VULNERABILITIES, list);
    return updatedVuln;
  },

  updateStatus: async (id: string, status: VulnerabilityStatus): Promise<Vulnerability> => {
    return vulnerabilitiesService.update(id, { status });
  },

  updateReproducibility: async (id: string, reproducibilityStatus: ReproducibilityStatus): Promise<Vulnerability> => {
    return vulnerabilitiesService.update(id, { reproducibilityStatus });
  },

  updateValidation: async (id: string, validationStatus: ValidationStatus): Promise<Vulnerability> => {
    return vulnerabilitiesService.update(id, { validationStatus });
  },

  delete: async (id: string): Promise<void> => {
    const list = await vulnerabilitiesService.getAll();
    const updated = list.filter((v) => v.id !== id);
    setStoredItem(STORAGE_KEYS.VULNERABILITIES, updated);
  }
};
