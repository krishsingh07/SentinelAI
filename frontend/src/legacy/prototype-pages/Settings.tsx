import React, { useState } from 'react';
import {
  Settings as SettingsIcon,
  User,
  Shield,
  Bell,
  Server,
  RefreshCw,
  Sliders,
  CheckCircle2,
  AlertTriangle,
  RotateCcw,
  ExternalLink,
  Cpu
} from 'lucide-react';
import { useApp } from '../context/AppContext';
import { ConfirmationDialog } from '../components/common/ConfirmationDialog';

export const Settings: React.FC = () => {
  const { settings, updateSettings, resetAllDemoData, checkBackendConnection, showToast } = useApp();

  const [activeTab, setActiveTab] = useState<'profile' | 'scanner' | 'notifications' | 'backend'>('profile');

  // Form states
  const [profileName, setProfileName] = useState(settings.profile.name);
  const [profileEmail, setProfileEmail] = useState(settings.profile.email);
  const [profileRole, setProfileRole] = useState(settings.profile.role);
  const [profileOrg, setProfileOrg] = useState(settings.profile.organization);

  const [scannerConcurrency, setScannerConcurrency] = useState(settings.scanner.concurrency);
  const [scannerTimeout, setScannerTimeout] = useState(settings.scanner.timeoutSeconds);
  const [scannerFollowRedirects, setScannerFollowRedirects] = useState(settings.scanner.followRedirects);
  const [scannerUserAgent, setScannerUserAgent] = useState(settings.scanner.userAgent);
  const [scannerRateLimit, setScannerRateLimit] = useState(settings.scanner.rateLimitPerSec);
  const [scannerPassiveOnly, setScannerPassiveOnly] = useState(settings.scanner.passiveOnly);

  const [notifEmailAlerts, setNotifEmailAlerts] = useState(settings.notifications.emailAlerts);
  const [notifScanCompleted, setNotifScanCompleted] = useState(settings.notifications.scanCompleted);
  const [notifCriticalFound, setNotifCriticalFound] = useState(settings.notifications.criticalFound);
  const [notifWeeklyDigest, setNotifWeeklyDigest] = useState(settings.notifications.weeklyDigest);

  const [backendApiUrl, setBackendApiUrl] = useState(settings.backend.apiUrl);
  const [isTestingBackend, setIsTestingBackend] = useState(false);
  const [showResetConfirm, setShowResetConfirm] = useState(false);

  const handleSaveProfile = (e: React.FormEvent) => {
    e.preventDefault();
    updateSettings({
      profile: {
        name: profileName,
        email: profileEmail,
        role: profileRole,
        organization: profileOrg
      }
    });
  };

  const handleSaveScanner = (e: React.FormEvent) => {
    e.preventDefault();
    updateSettings({
      scanner: {
        ...settings.scanner,
        concurrency: scannerConcurrency,
        timeoutSeconds: scannerTimeout,
        followRedirects: scannerFollowRedirects,
        userAgent: scannerUserAgent,
        rateLimitPerSec: scannerRateLimit,
        passiveOnly: scannerPassiveOnly
      }
    });
  };

  const handleSaveNotifications = (e: React.FormEvent) => {
    e.preventDefault();
    updateSettings({
      notifications: {
        emailAlerts: notifEmailAlerts,
        scanCompleted: notifScanCompleted,
        criticalFound: notifCriticalFound,
        weeklyDigest: notifWeeklyDigest
      }
    });
  };

  const handleTestBackend = async () => {
    setIsTestingBackend(true);
    updateSettings({
      backend: {
        ...settings.backend,
        apiUrl: backendApiUrl
      }
    });
    await checkBackendConnection();
    setIsTestingBackend(false);
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div>
        <h2 className="text-xl font-bold text-white tracking-wide">Platform Configuration & Settings</h2>
        <p className="text-xs text-slate-400 mt-1">
          Configure security assessment engine parameters, assessor profile, and backend API integration.
        </p>
      </div>

      {/* Tabs */}
      <div className="flex border-b border-slate-800 space-x-2 overflow-x-auto">
        <button
          onClick={() => setActiveTab('profile')}
          className={`flex items-center gap-2 border-b-2 px-4 py-2.5 text-xs font-semibold transition-colors ${
            activeTab === 'profile'
              ? 'border-blue-500 text-blue-400'
              : 'border-transparent text-slate-400 hover:text-slate-200'
          }`}
        >
          <User className="h-4 w-4" />
          Assessor Profile
        </button>

        <button
          onClick={() => setActiveTab('scanner')}
          className={`flex items-center gap-2 border-b-2 px-4 py-2.5 text-xs font-semibold transition-colors ${
            activeTab === 'scanner'
              ? 'border-blue-500 text-blue-400'
              : 'border-transparent text-slate-400 hover:text-slate-200'
          }`}
        >
          <Sliders className="h-4 w-4" />
          Scanner Engine
        </button>

        <button
          onClick={() => setActiveTab('notifications')}
          className={`flex items-center gap-2 border-b-2 px-4 py-2.5 text-xs font-semibold transition-colors ${
            activeTab === 'notifications'
              ? 'border-blue-500 text-blue-400'
              : 'border-transparent text-slate-400 hover:text-slate-200'
          }`}
        >
          <Bell className="h-4 w-4" />
          Notifications
        </button>

        <button
          onClick={() => setActiveTab('backend')}
          className={`flex items-center gap-2 border-b-2 px-4 py-2.5 text-xs font-semibold transition-colors ${
            activeTab === 'backend'
              ? 'border-blue-500 text-blue-400'
              : 'border-transparent text-slate-400 hover:text-slate-200'
          }`}
        >
          <Server className="h-4 w-4" />
          Backend Integration
        </button>
      </div>

      {/* Tab 1: Profile */}
      {activeTab === 'profile' && (
        <form onSubmit={handleSaveProfile} className="glass-card rounded-xl border border-slate-800 p-6 space-y-4 max-w-2xl">
          <h3 className="text-sm font-semibold text-white">Lead Assessor Profile</h3>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label className="block text-xs font-semibold text-slate-400 uppercase tracking-wider mb-1">
                Full Name
              </label>
              <input
                type="text"
                required
                value={profileName}
                onChange={(e) => setProfileName(e.target.value)}
                className="w-full rounded-lg bg-slate-950 border border-slate-800 p-2.5 text-xs text-white focus:border-blue-500 focus:outline-none"
              />
            </div>

            <div>
              <label className="block text-xs font-semibold text-slate-400 uppercase tracking-wider mb-1">
                Official Email
              </label>
              <input
                type="email"
                required
                value={profileEmail}
                onChange={(e) => setProfileEmail(e.target.value)}
                className="w-full rounded-lg bg-slate-950 border border-slate-800 p-2.5 text-xs text-white focus:border-blue-500 focus:outline-none"
              />
            </div>

            <div>
              <label className="block text-xs font-semibold text-slate-400 uppercase tracking-wider mb-1">
                Professional Role / Title
              </label>
              <input
                type="text"
                value={profileRole}
                onChange={(e) => setProfileRole(e.target.value)}
                className="w-full rounded-lg bg-slate-950 border border-slate-800 p-2.5 text-xs text-white focus:border-blue-500 focus:outline-none"
              />
            </div>

            <div>
              <label className="block text-xs font-semibold text-slate-400 uppercase tracking-wider mb-1">
                Security Organization / Firm
              </label>
              <input
                type="text"
                value={profileOrg}
                onChange={(e) => setProfileOrg(e.target.value)}
                className="w-full rounded-lg bg-slate-950 border border-slate-800 p-2.5 text-xs text-white focus:border-blue-500 focus:outline-none"
              />
            </div>
          </div>

          <div className="pt-3 border-t border-slate-800 flex justify-end">
            <button
              type="submit"
              className="rounded-lg bg-blue-600 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-500 shadow-glow-sm"
            >
              Save Profile
            </button>
          </div>
        </form>
      )}

      {/* Tab 2: Scanner Engine Configuration */}
      {activeTab === 'scanner' && (
        <form onSubmit={handleSaveScanner} className="glass-card rounded-xl border border-slate-800 p-6 space-y-4 max-w-2xl">
          <h3 className="text-sm font-semibold text-white">Assessment Engine Tuning</h3>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label className="block text-xs font-semibold text-slate-400 uppercase tracking-wider mb-1">
                Concurrency Threads (1 - 20)
              </label>
              <input
                type="number"
                min={1}
                max={20}
                value={scannerConcurrency}
                onChange={(e) => setScannerConcurrency(Number(e.target.value))}
                className="w-full rounded-lg bg-slate-950 border border-slate-800 p-2.5 text-xs text-white focus:border-blue-500 focus:outline-none"
              />
            </div>

            <div>
              <label className="block text-xs font-semibold text-slate-400 uppercase tracking-wider mb-1">
                Request Timeout (seconds)
              </label>
              <input
                type="number"
                min={2}
                max={60}
                value={scannerTimeout}
                onChange={(e) => setScannerTimeout(Number(e.target.value))}
                className="w-full rounded-lg bg-slate-950 border border-slate-800 p-2.5 text-xs text-white focus:border-blue-500 focus:outline-none"
              />
            </div>

            <div>
              <label className="block text-xs font-semibold text-slate-400 uppercase tracking-wider mb-1">
                Rate Limit (Req/sec)
              </label>
              <input
                type="number"
                min={1}
                max={50}
                value={scannerRateLimit}
                onChange={(e) => setScannerRateLimit(Number(e.target.value))}
                className="w-full rounded-lg bg-slate-950 border border-slate-800 p-2.5 text-xs text-white focus:border-blue-500 focus:outline-none"
              />
            </div>

            <div>
              <label className="block text-xs font-semibold text-slate-400 uppercase tracking-wider mb-1">
                Safe Assessment Mode
              </label>
              <div className="flex items-center gap-2 mt-2">
                <input
                  type="checkbox"
                  id="passiveOnly"
                  checked={scannerPassiveOnly}
                  onChange={(e) => setScannerPassiveOnly(e.target.checked)}
                  className="rounded border-slate-700 bg-slate-900 text-blue-600 focus:ring-0"
                />
                <label htmlFor="passiveOnly" className="text-xs text-slate-300">
                  Enforce Passive Inspection Only (Non-destructive)
                </label>
              </div>
            </div>
          </div>

          <div>
            <label className="block text-xs font-semibold text-slate-400 uppercase tracking-wider mb-1">
              Custom HTTP User-Agent String
            </label>
            <input
              type="text"
              value={scannerUserAgent}
              onChange={(e) => setScannerUserAgent(e.target.value)}
              className="w-full rounded-lg bg-slate-950 border border-slate-800 p-2.5 text-xs font-mono text-white focus:border-blue-500 focus:outline-none"
            />
          </div>

          <div className="pt-3 border-t border-slate-800 flex justify-end">
            <button
              type="submit"
              className="rounded-lg bg-blue-600 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-500 shadow-glow-sm"
            >
              Update Scanner Config
            </button>
          </div>
        </form>
      )}

      {/* Tab 3: Notifications */}
      {activeTab === 'notifications' && (
        <form onSubmit={handleSaveNotifications} className="glass-card rounded-xl border border-slate-800 p-6 space-y-4 max-w-2xl">
          <h3 className="text-sm font-semibold text-white">Security Alerts & Notification Triggers</h3>

          <div className="space-y-3">
            <label className="flex items-center gap-3 rounded-lg bg-slate-950 p-3 border border-slate-800 cursor-pointer">
              <input
                type="checkbox"
                checked={notifEmailAlerts}
                onChange={(e) => setNotifEmailAlerts(e.target.checked)}
                className="rounded border-slate-700 bg-slate-900 text-blue-600 focus:ring-0"
              />
              <div>
                <span className="text-xs font-semibold text-white block">Email Dispatch Alerts</span>
                <span className="text-[11px] text-slate-400">Receive critical findings dispatch directly to your inbox.</span>
              </div>
            </label>

            <label className="flex items-center gap-3 rounded-lg bg-slate-950 p-3 border border-slate-800 cursor-pointer">
              <input
                type="checkbox"
                checked={notifCriticalFound}
                onChange={(e) => setNotifCriticalFound(e.target.checked)}
                className="rounded border-slate-700 bg-slate-900 text-blue-600 focus:ring-0"
              />
              <div>
                <span className="text-xs font-semibold text-white block">Critical Severity Immediate Broadcast</span>
                <span className="text-[11px] text-slate-400">Trigger immediate webhook/toast on CVSS 9.0+ detection.</span>
              </div>
            </label>

            <label className="flex items-center gap-3 rounded-lg bg-slate-950 p-3 border border-slate-800 cursor-pointer">
              <input
                type="checkbox"
                checked={notifScanCompleted}
                onChange={(e) => setNotifScanCompleted(e.target.checked)}
                className="rounded border-slate-700 bg-slate-900 text-blue-600 focus:ring-0"
              />
              <div>
                <span className="text-xs font-semibold text-white block">Scan Finished Summary</span>
                <span className="text-[11px] text-slate-400">Notify when automated passive assessment concludes.</span>
              </div>
            </label>
          </div>

          <div className="pt-3 border-t border-slate-800 flex justify-end">
            <button
              type="submit"
              className="rounded-lg bg-blue-600 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-500 shadow-glow-sm"
            >
              Save Notification Preferences
            </button>
          </div>
        </form>
      )}

      {/* Tab 4: Backend Integration Diagnostics */}
      {activeTab === 'backend' && (
        <div className="space-y-6 max-w-3xl">
          <div className="glass-card rounded-xl border border-slate-800 p-6 space-y-4">
            <div className="flex items-center justify-between pb-3 border-b border-slate-800">
              <div>
                <h3 className="text-sm font-semibold text-white">FastAPI Backend Bridge</h3>
                <p className="text-xs text-slate-400 mt-0.5">
                  Connect SentinelAI to your Python FastAPI security scanning microservice.
                </p>
              </div>

              <span
                className={`flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-semibold ${
                  settings.backend.isConnected
                    ? 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/30'
                    : 'bg-amber-500/10 text-amber-300 border border-amber-500/30'
                }`}
              >
                <span
                  className={`h-2 w-2 rounded-full ${
                    settings.backend.isConnected ? 'bg-emerald-400' : 'bg-amber-400'
                  }`}
                />
                {settings.backend.isConnected ? 'Backend Online' : 'Local Demo Mode (Fallback)'}
              </span>
            </div>

            <div>
              <label className="block text-xs font-semibold text-slate-400 uppercase tracking-wider mb-1.5">
                Backend API URL (VITE_API_BASE_URL)
              </label>
              <div className="flex gap-2">
                <input
                  type="url"
                  value={backendApiUrl}
                  onChange={(e) => setBackendApiUrl(e.target.value)}
                  placeholder="http://127.0.0.1:8000"
                  className="flex-1 rounded-lg bg-slate-950 border border-slate-800 p-2.5 text-xs font-mono text-white focus:border-blue-500 focus:outline-none"
                />
                <button
                  type="button"
                  disabled={isTestingBackend}
                  onClick={handleTestBackend}
                  className="rounded-lg bg-blue-600 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-500 shadow-glow-sm flex items-center gap-2"
                >
                  <RefreshCw className={`h-3.5 w-3.5 ${isTestingBackend ? 'animate-spin' : ''}`} />
                  Test Connection
                </button>
              </div>
              <span className="mt-1.5 block text-[11px] text-slate-500">
                Default: http://127.0.0.1:8000. When unavailable, frontend operates seamlessly with complete local storage persistence.
              </span>
            </div>

            {/* FastAPI Architecture Endpoint Map */}
            <div className="mt-4 pt-4 border-t border-slate-800">
              <h4 className="text-xs font-bold uppercase tracking-wider text-slate-400 mb-2">
                FastAPI Backend Route Specifications
              </h4>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-[11px] font-mono">
                <div className="rounded bg-slate-950 p-2 border border-slate-800/80 flex items-center justify-between">
                  <span className="text-emerald-400">POST</span>
                  <span className="text-slate-300">/api/auth/login</span>
                </div>
                <div className="rounded bg-slate-950 p-2 border border-slate-800/80 flex items-center justify-between">
                  <span className="text-blue-400">GET/POST</span>
                  <span className="text-slate-300">/api/targets</span>
                </div>
                <div className="rounded bg-slate-950 p-2 border border-slate-800/80 flex items-center justify-between">
                  <span className="text-blue-400">GET/POST</span>
                  <span className="text-slate-300">/api/scans/start</span>
                </div>
                <div className="rounded bg-slate-950 p-2 border border-slate-800/80 flex items-center justify-between">
                  <span className="text-blue-400">GET</span>
                  <span className="text-slate-300">/api/findings</span>
                </div>
                <div className="rounded bg-slate-950 p-2 border border-slate-800/80 flex items-center justify-between">
                  <span className="text-purple-400">POST</span>
                  <span className="text-slate-300">/api/ai/analyze</span>
                </div>
                <div className="rounded bg-slate-950 p-2 border border-slate-800/80 flex items-center justify-between">
                  <span className="text-amber-400">POST</span>
                  <span className="text-slate-300">/api/reports/generate</span>
                </div>
              </div>
            </div>
          </div>

          {/* Reset Demo Data Danger Zone */}
          <div className="glass-card rounded-xl border border-rose-900/40 p-6 bg-rose-950/10">
            <div className="flex items-center justify-between">
              <div>
                <h4 className="text-sm font-semibold text-white">Reset Demo Environment</h4>
                <p className="text-xs text-slate-400 mt-0.5">
                  Clear custom scans, targets and findings, and reload factory sample security datasets.
                </p>
              </div>

              <button
                type="button"
                onClick={() => setShowResetConfirm(true)}
                className="flex items-center gap-1.5 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3.5 py-2 text-xs font-semibold text-rose-300 hover:bg-rose-500 hover:text-white transition-all"
              >
                <RotateCcw className="h-3.5 w-3.5" />
                Reset All Data
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Reset Confirmation Dialog */}
      {showResetConfirm && (
        <ConfirmationDialog
          isOpen={showResetConfirm}
          onClose={() => setShowResetConfirm(false)}
          onConfirm={() => resetAllDemoData()}
          title="Reset to Demo State"
          description="Are you sure you want to reset all targets, findings, scans, evidence, and reports to default demo state? Any custom items will be overwritten."
          confirmText="Yes, Reset Everything"
          isDestructive={true}
        />
      )}
    </div>
  );
};
