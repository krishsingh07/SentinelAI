import React, { createContext, useContext, useState, useEffect, ReactNode, useCallback } from 'react';
import {
  Target,
  Vulnerability,
  Scan,
  Evidence,
  SecurityReport,
  AppSettings,
  ToastItem,
  ToastType,
  VulnerabilityStatus,
  ReproducibilityStatus,
  ValidationStatus,
  ScanLog
} from '../types';
import { initStorage, resetToDemoData, getStoredItem, setStoredItem, STORAGE_KEYS } from '../services/storageService';
import { targetsService } from '../services/targetsService';
import { vulnerabilitiesService } from '../services/vulnerabilitiesService';
import { scansService } from '../services/scansService';
import { evidenceService } from '../services/evidenceService';
import { reportsService } from '../services/reportsService';
import { checkBackendHealth } from '../services/apiClient';
import { INITIAL_SETTINGS } from '../data/mockData';

interface AppContextType {
  // Targets
  targets: Target[];
  addTarget: (target: Omit<Target, 'id' | 'createdAt' | 'lastScanDate' | 'riskScore'>) => Promise<Target>;
  updateTarget: (id: string, updates: Partial<Target>) => Promise<Target>;
  deleteTarget: (id: string) => Promise<void>;
  toggleAuthorization: (id: string, authorized: boolean, authorizedBy: string) => Promise<Target>;

  // Scans
  scans: Scan[];
  isScanning: boolean;
  activeScan: Scan | null;
  activeScanProgress: number;
  activeScanLogs: ScanLog[];
  startScan: (target: Target, scanType: any, selectedChecks: string[]) => Promise<Scan>;

  // Vulnerabilities
  vulnerabilities: Vulnerability[];
  addVulnerability: (vuln: Omit<Vulnerability, 'id' | 'discoveryDate' | 'evidenceCount'>) => Promise<Vulnerability>;
  updateVulnerability: (id: string, updates: Partial<Vulnerability>) => Promise<Vulnerability>;
  deleteVulnerability: (id: string) => Promise<void>;
  updateVulnStatus: (id: string, status: VulnerabilityStatus) => Promise<Vulnerability>;
  updateVulnReproducibility: (id: string, repStatus: ReproducibilityStatus) => Promise<Vulnerability>;
  updateVulnValidation: (id: string, valStatus: ValidationStatus) => Promise<Vulnerability>;

  // Evidence
  evidences: Evidence[];
  addEvidence: (evidence: Omit<Evidence, 'id' | 'timestamp'>) => Promise<Evidence>;
  deleteEvidence: (id: string) => Promise<void>;

  // Reports
  reports: SecurityReport[];
  createReport: (params: { title: string; targetId: string; author: string; format: 'pdf' | 'csv' | 'json' }) => Promise<SecurityReport>;
  deleteReport: (id: string) => Promise<void>;
  exportReportPDF: (report: SecurityReport) => Promise<void>;
  exportReportCSV: (report: SecurityReport) => Promise<void>;

  // Settings & System
  settings: AppSettings;
  updateSettings: (newSettings: Partial<AppSettings>) => void;
  resetAllDemoData: () => void;
  checkBackendConnection: () => Promise<void>;

  // Toasts
  toasts: ToastItem[];
  showToast: (type: ToastType, title: string, message?: string) => void;
  removeToast: (id: string) => void;
}

const AppContext = createContext<AppContextType | undefined>(undefined);

export const AppProvider: React.FC<{ children: ReactNode }> = ({ children }) => {
  const [targets, setTargets] = useState<Target[]>([]);
  const [vulnerabilities, setVulnerabilities] = useState<Vulnerability[]>([]);
  const [scans, setScans] = useState<Scan[]>([]);
  const [evidences, setEvidences] = useState<Evidence[]>([]);
  const [reports, setReports] = useState<SecurityReport[]>([]);
  const [settings, setSettings] = useState<AppSettings>(INITIAL_SETTINGS);

  // Scanning engine states
  const [isScanning, setIsScanning] = useState(false);
  const [activeScan, setActiveScan] = useState<Scan | null>(null);
  const [activeScanProgress, setActiveScanProgress] = useState(0);
  const [activeScanLogs, setActiveScanLogs] = useState<ScanLog[]>([]);

  // Toast notifications
  const [toasts, setToasts] = useState<ToastItem[]>([]);

  const showToast = useCallback((type: ToastType, title: string, message?: string) => {
    const id = `toast-${Date.now()}-${Math.random().toString(36).substr(2, 5)}`;
    setToasts((prev) => [...prev, { id, type, title, message }]);
    setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 4500);
  }, []);

  const removeToast = useCallback((id: string) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  // Initialize data on mount
  const refreshAllData = useCallback(async () => {
    initStorage();
    const [tList, vList, sList, eList, rList] = await Promise.all([
      targetsService.getAll(),
      vulnerabilitiesService.getAll(),
      scansService.getAll(),
      evidenceService.getAll(),
      reportsService.getAll()
    ]);
    const storedSettings = getStoredItem<AppSettings>(STORAGE_KEYS.SETTINGS, INITIAL_SETTINGS);

    setTargets(tList);
    setVulnerabilities(vList);
    setScans(sList);
    setEvidences(eList);
    setReports(rList);
    setSettings(storedSettings);
  }, []);

  useEffect(() => {
    refreshAllData();
  }, [refreshAllData]);

  // Target operations
  const addTarget = async (data: Omit<Target, 'id' | 'createdAt' | 'lastScanDate' | 'riskScore'>) => {
    try {
      const created = await targetsService.create(data);
      setTargets((prev) => [created, ...prev]);
      showToast('success', 'Target Created', `Target "${created.name}" has been registered.`);
      return created;
    } catch (err: any) {
      showToast('error', 'Error Creating Target', err.message);
      throw err;
    }
  };

  const updateTarget = async (id: string, updates: Partial<Target>) => {
    try {
      const updated = await targetsService.update(id, updates);
      setTargets((prev) => prev.map((t) => (t.id === id ? updated : t)));
      showToast('success', 'Target Updated', `Changes to "${updated.name}" have been saved.`);
      return updated;
    } catch (err: any) {
      showToast('error', 'Update Failed', err.message);
      throw err;
    }
  };

  const deleteTarget = async (id: string) => {
    try {
      await targetsService.delete(id);
      setTargets((prev) => prev.filter((t) => t.id !== id));
      showToast('info', 'Target Removed', 'The target application has been deleted from scope.');
    } catch (err: any) {
      showToast('error', 'Delete Failed', err.message);
      throw err;
    }
  };

  const toggleAuthorization = async (id: string, authorized: boolean, authorizedBy: string) => {
    try {
      const updated = await targetsService.setAuthorization(id, authorized, authorizedBy);
      setTargets((prev) => prev.map((t) => (t.id === id ? updated : t)));
      showToast(
        authorized ? 'success' : 'warning',
        authorized ? 'Assessment Authorized' : 'Authorization Revoked',
        `Target "${updated.name}" status updated to ${updated.authorizationStatus}.`
      );
      return updated;
    } catch (err: any) {
      showToast('error', 'Authorization Update Failed', err.message);
      throw err;
    }
  };

  // Scanning operation
  const startScan = async (target: Target, scanType: any, selectedChecks: string[]) => {
    setIsScanning(true);
    setActiveScanProgress(5);
    setActiveScanLogs([]);

    try {
      showToast('info', 'Assessment Started', `Executing passive security checks on ${target.name}...`);
      
      const completedScan = await scansService.startScan({
        target,
        scanType,
        selectedChecks,
        initiatedBy: settings.profile.name,
        onProgress: (progress, currentLog) => {
          setActiveScanProgress(progress);
          setActiveScanLogs((prev) => [...prev, currentLog]);
        }
      });

      setActiveScan(completedScan);
      setIsScanning(false);
      await refreshAllData();
      showToast('success', 'Scan Completed', `Discovered findings have been indexed into the vulnerability inventory.`);
      return completedScan;
    } catch (err: any) {
      setIsScanning(false);
      showToast('error', 'Scan Interrupted', err.message);
      throw err;
    }
  };

  // Vulnerability operations
  const addVulnerability = async (data: Omit<Vulnerability, 'id' | 'discoveryDate' | 'evidenceCount'>) => {
    const created = await vulnerabilitiesService.create(data);
    setVulnerabilities((prev) => [created, ...prev]);
    showToast('success', 'Finding Recorded', `New finding "${created.name}" created.`);
    return created;
  };

  const updateVulnerability = async (id: string, updates: Partial<Vulnerability>) => {
    const updated = await vulnerabilitiesService.update(id, updates);
    setVulnerabilities((prev) => prev.map((v) => (v.id === id ? updated : v)));
    showToast('success', 'Finding Updated', `Changes to "${updated.name}" have been saved.`);
    return updated;
  };

  const deleteVulnerability = async (id: string) => {
    await vulnerabilitiesService.delete(id);
    setVulnerabilities((prev) => prev.filter((v) => v.id !== id));
    showToast('info', 'Finding Deleted', 'Vulnerability record removed from inventory.');
  };

  const updateVulnStatus = async (id: string, status: VulnerabilityStatus) => {
    const updated = await vulnerabilitiesService.updateStatus(id, status);
    setVulnerabilities((prev) => prev.map((v) => (v.id === id ? updated : v)));
    showToast('success', 'Status Updated', `Finding marked as ${status.replace('_', ' ').toUpperCase()}.`);
    return updated;
  };

  const updateVulnReproducibility = async (id: string, repStatus: ReproducibilityStatus) => {
    const updated = await vulnerabilitiesService.updateReproducibility(id, repStatus);
    setVulnerabilities((prev) => prev.map((v) => (v.id === id ? updated : v)));
    showToast('info', 'Reproducibility Updated', `Status marked as ${repStatus.replace('_', ' ')}.`);
    return updated;
  };

  const updateVulnValidation = async (id: string, valStatus: ValidationStatus) => {
    const updated = await vulnerabilitiesService.updateValidation(id, valStatus);
    setVulnerabilities((prev) => prev.map((v) => (v.id === id ? updated : v)));
    showToast('info', 'Validation Updated', `Finding marked as ${valStatus.replace('_', ' ')}.`);
    return updated;
  };

  // Evidence operations
  const addEvidence = async (data: Omit<Evidence, 'id' | 'timestamp'>) => {
    const created = await evidenceService.create(data);
    setEvidences((prev) => [created, ...prev]);
    
    // Update evidence count on associated vulnerability
    if (data.vulnerabilityId) {
      const vuln = vulnerabilities.find((v) => v.id === data.vulnerabilityId);
      if (vuln) {
        await updateVulnerability(vuln.id, { evidenceCount: (vuln.evidenceCount || 0) + 1 });
      }
    }

    showToast('success', 'Evidence Attached', `Evidence "${created.title}" successfully recorded.`);
    return created;
  };

  const deleteEvidence = async (id: string) => {
    await evidenceService.delete(id);
    setEvidences((prev) => prev.filter((e) => e.id !== id));
    showToast('info', 'Evidence Removed', 'Evidence artifact deleted.');
  };

  // Report operations
  const createReport = async (params: { title: string; targetId: string; author: string; format: 'pdf' | 'csv' | 'json' }) => {
    const created = await reportsService.create(params);
    setReports((prev) => [created, ...prev]);
    showToast('success', 'Report Generated', `Security Report "${created.title}" is ready.`);
    return created;
  };

  const deleteReport = async (id: string) => {
    await reportsService.delete(id);
    setReports((prev) => prev.filter((r) => r.id !== id));
    showToast('info', 'Report Deleted', 'Report removed from history.');
  };

  const exportReportPDF = async (report: SecurityReport) => {
    try {
      showToast('info', 'Preparing PDF', 'Compiling assessment data into formal PDF document...');
      await reportsService.exportToPDF(report);
      showToast('success', 'PDF Downloaded', 'Security report PDF has been downloaded to your system.');
    } catch (err: any) {
      showToast('error', 'Export Failed', err.message);
    }
  };

  const exportReportCSV = async (report: SecurityReport) => {
    try {
      await reportsService.exportToCSV(report);
      showToast('success', 'CSV Downloaded', 'Findings export CSV has been downloaded to your system.');
    } catch (err: any) {
      showToast('error', 'CSV Export Failed', err.message);
    }
  };

  // Settings & System operations
  const updateSettings = (newSettings: Partial<AppSettings>) => {
    const updated = { ...settings, ...newSettings };
    setSettings(updated);
    setStoredItem(STORAGE_KEYS.SETTINGS, updated);
    showToast('success', 'Settings Saved', 'Preferences have been updated.');
  };

  const resetAllDemoData = () => {
    resetToDemoData();
    refreshAllData();
    showToast('info', 'Demo Data Reset', 'Platform data has been refreshed to initial demo state.');
  };

  const checkBackendConnection = async () => {
    showToast('info', 'Diagnosing Backend', `Checking connectivity to ${settings.backend.apiUrl}...`);
    const health = await checkBackendHealth(settings.backend.apiUrl);
    const updated = {
      ...settings,
      backend: {
        ...settings.backend,
        isConnected: health.isOnline,
        lastPing: new Date().toLocaleTimeString()
      }
    };
    setSettings(updated);
    setStoredItem(STORAGE_KEYS.SETTINGS, updated);

    if (health.isOnline) {
      showToast('success', 'Backend Connected', `FastAPI backend reached successfully (${health.latencyMs}ms).`);
    } else {
      showToast('warning', 'Backend Unreachable', health.message);
    }
  };

  return (
    <AppContext.Provider
      value={{
        targets,
        addTarget,
        updateTarget,
        deleteTarget,
        toggleAuthorization,

        scans,
        isScanning,
        activeScan,
        activeScanProgress,
        activeScanLogs,
        startScan,

        vulnerabilities,
        addVulnerability,
        updateVulnerability,
        deleteVulnerability,
        updateVulnStatus,
        updateVulnReproducibility,
        updateVulnValidation,

        evidences,
        addEvidence,
        deleteEvidence,

        reports,
        createReport,
        deleteReport,
        exportReportPDF,
        exportReportCSV,

        settings,
        updateSettings,
        resetAllDemoData,
        checkBackendConnection,

        toasts,
        showToast,
        removeToast
      }}
    >
      {children}
    </AppContext.Provider>
  );
};

export const useApp = () => {
  const context = useContext(AppContext);
  if (!context) {
    throw new Error('useApp must be used within an AppProvider');
  }
  return context;
};
