import { Target, Vulnerability, Scan, Evidence, SecurityReport, AppSettings } from '../types';
import {
  INITIAL_TARGETS,
  INITIAL_VULNERABILITIES,
  INITIAL_SCANS,
  INITIAL_EVIDENCES,
  INITIAL_REPORTS,
  INITIAL_SETTINGS
} from '../data/mockData';

const STORAGE_KEYS = {
  TARGETS: 'sentinel_targets',
  VULNERABILITIES: 'sentinel_vulnerabilities',
  SCANS: 'sentinel_scans',
  EVIDENCE: 'sentinel_evidence',
  REPORTS: 'sentinel_reports',
  SETTINGS: 'sentinel_settings',
  INITIALIZED: 'sentinel_initialized_v2'
};

export const initStorage = (): void => {
  if (!localStorage.getItem(STORAGE_KEYS.INITIALIZED)) {
    resetToDemoData();
  }
};

export const resetToDemoData = (): void => {
  localStorage.setItem(STORAGE_KEYS.TARGETS, JSON.stringify(INITIAL_TARGETS));
  localStorage.setItem(STORAGE_KEYS.VULNERABILITIES, JSON.stringify(INITIAL_VULNERABILITIES));
  localStorage.setItem(STORAGE_KEYS.SCANS, JSON.stringify(INITIAL_SCANS));
  localStorage.setItem(STORAGE_KEYS.EVIDENCE, JSON.stringify(INITIAL_EVIDENCES));
  localStorage.setItem(STORAGE_KEYS.REPORTS, JSON.stringify(INITIAL_REPORTS));
  localStorage.setItem(STORAGE_KEYS.SETTINGS, JSON.stringify(INITIAL_SETTINGS));
  localStorage.setItem(STORAGE_KEYS.INITIALIZED, 'true');
};

export const getStoredItem = <T>(key: string, defaultValue: T): T => {
  try {
    const item = localStorage.getItem(key);
    return item ? JSON.parse(item) : defaultValue;
  } catch (e) {
    console.error(`Failed to read ${key} from localStorage:`, e);
    return defaultValue;
  }
};

export const setStoredItem = <T>(key: string, value: T): void => {
  try {
    localStorage.setItem(key, JSON.stringify(value));
  } catch (e) {
    console.error(`Failed to save ${key} to localStorage:`, e);
  }
};

export { STORAGE_KEYS };
