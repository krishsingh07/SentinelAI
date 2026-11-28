import { Target } from '../types';
import { getStoredItem, setStoredItem, STORAGE_KEYS } from './storageService';
import { INITIAL_TARGETS } from '../data/mockData';

export const targetsService = {
  getAll: async (): Promise<Target[]> => {
    return getStoredItem<Target[]>(STORAGE_KEYS.TARGETS, INITIAL_TARGETS);
  },

  getById: async (id: string): Promise<Target | undefined> => {
    const targets = await targetsService.getAll();
    return targets.find((t) => t.id === id);
  },

  create: async (targetData: Omit<Target, 'id' | 'createdAt' | 'lastScanDate' | 'riskScore'>): Promise<Target> => {
    const targets = await targetsService.getAll();
    const newTarget: Target = {
      ...targetData,
      id: `tgt-${Date.now().toString().slice(-4)}`,
      createdAt: new Date().toISOString().split('T')[0],
      lastScanDate: null,
      riskScore: 100, // Starts at baseline 100 until scanned
    };
    const updated = [newTarget, ...targets];
    setStoredItem(STORAGE_KEYS.TARGETS, updated);
    return newTarget;
  },

  update: async (id: string, updates: Partial<Target>): Promise<Target> => {
    const targets = await targetsService.getAll();
    const index = targets.findIndex((t) => t.id === id);
    if (index === -1) {
      throw new Error(`Target with ID ${id} not found.`);
    }
    const updatedTarget = { ...targets[index], ...updates };
    targets[index] = updatedTarget;
    setStoredItem(STORAGE_KEYS.TARGETS, targets);
    return updatedTarget;
  },

  archive: async (id: string): Promise<Target> => {
    const targets = await targetsService.getAll();
    const index = targets.findIndex((t) => t.id === id);
    if (index === -1) throw new Error(`Target with ID ${id} not found.`);
    const current = targets[index];
    const updatedTarget: Target = {
      ...current,
      isArchived: true,
      archivedAt: new Date().toISOString(),
      previousAuthorizationStatus: current.authorizationStatus,
    };
    targets[index] = updatedTarget;
    setStoredItem(STORAGE_KEYS.TARGETS, targets);
    return updatedTarget;
  },

  restore: async (id: string): Promise<Target> => {
    const targets = await targetsService.getAll();
    const index = targets.findIndex((t) => t.id === id);
    if (index === -1) throw new Error(`Target with ID ${id} not found.`);
    const current = targets[index];
    const wasAuthorized = current.previousAuthorizationStatus === 'authorized' && Boolean(current.authorizedBy);
    const updatedTarget: Target = {
      ...current,
      isArchived: false,
      archivedAt: null,
      authorizationStatus: wasAuthorized ? 'authorized' : 'pending',
    };
    targets[index] = updatedTarget;
    setStoredItem(STORAGE_KEYS.TARGETS, targets);
    return updatedTarget;
  },

  delete: async (id: string): Promise<void> => {
    await targetsService.archive(id);
  },

  setAuthorization: async (id: string, authorized: boolean, authorizedBy: string): Promise<Target> => {
    return targetsService.update(id, {
      authorizationStatus: authorized ? 'authorized' : 'unauthorized',
      authorizedBy: authorized ? authorizedBy : 'Authorization Revoked',
      authorizationDate: new Date().toISOString().split('T')[0]
    });
  }
};
