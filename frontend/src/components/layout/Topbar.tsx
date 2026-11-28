import React, { useEffect, useRef, useState } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import {
  Bell,
  Search,
  ShieldCheck,
  ChevronRight,
  Menu,
  Sparkles,
  LogOut,
  LogIn,
  RotateCcw,
  Moon,
  Sun,
} from 'lucide-react';
import { useApp } from '../../context/AppContext';
import { useTheme } from '../../context/ThemeContext';
import { authService } from '../../services/authService';
import { apiClient } from '../../services/apiClient';
import { getApiErrorMessage } from '../../services/apiErrors';

interface TopbarProps {
  onMobileMenuToggle: () => void;
}

interface RecentScan {
  id: string;
  targetId: string;
  startedAt: string;
  httpStatus: number | null;
  findingCount: number;
  label: string;
}

interface DemoStatus {
  enabled: boolean;
  canManage: boolean;
  targets: number;
  scans: number;
  findings: number;
}

type OpenMenu = { kind: 'notifications' | 'profile'; pathname: string } | null;

export const Topbar: React.FC<TopbarProps> = ({ onMobileMenuToggle }) => {
  const location = useLocation();
  const navigate = useNavigate();
  const { showToast } = useApp();
  const { theme, toggleTheme } = useTheme();
  const currentUser = authService.getCurrentUser();

  const [openMenu, setOpenMenu] = useState<OpenMenu>(null);
  const [quickSearch, setQuickSearch] = useState('');
  const [recentScans, setRecentScans] = useState<RecentScan[] | null>(null);
  const [notificationsLoading, setNotificationsLoading] = useState(false);
  const [notificationsError, setNotificationsError] = useState('');
  const [includeDemoData, setIncludeDemoData] = useState(localStorage.getItem('sentinel_include_demo') !== 'false');
  const [demoStatus, setDemoStatus] = useState<DemoStatus | null>(null);
  const [demoStatusError, setDemoStatusError] = useState('');
  const [demoResetBusy, setDemoResetBusy] = useState(false);
  const notificationsRef = useRef<HTMLDivElement>(null);
  const profileMenuRef = useRef<HTMLDivElement>(null);
  const showNotifications = openMenu?.kind === 'notifications' && openMenu.pathname === location.pathname;
  const showProfileMenu = openMenu?.kind === 'profile' && openMenu.pathname === location.pathname;

  const loadRecentScans = async () => {
    setNotificationsLoading(true);
    setNotificationsError('');
    try {
      const response = await apiClient.get<{ recentScans: RecentScan[] }>('/api/analytics/overview');
      setRecentScans(response.data.recentScans);
    } catch (error: unknown) {
      setNotificationsError(getApiErrorMessage(error));
    } finally {
      setNotificationsLoading(false);
    }
  };

  useEffect(() => {
    apiClient.get<DemoStatus>('/api/demo/status')
      .then((response) => setDemoStatus(response.data))
      .catch((error: unknown) => setDemoStatusError(getApiErrorMessage(error)));
  }, []);

  useEffect(() => {
    const handlePointerDown = (event: MouseEvent) => {
      const target = event.target as Node;

      if (notificationsRef.current && !notificationsRef.current.contains(target)) {
        setOpenMenu((menu) => menu?.kind === 'notifications' ? null : menu);
      }

      if (profileMenuRef.current && !profileMenuRef.current.contains(target)) {
        setOpenMenu((menu) => menu?.kind === 'profile' ? null : menu);
      }
    };

    document.addEventListener('mousedown', handlePointerDown);

    return () => {
      document.removeEventListener('mousedown', handlePointerDown);
    };
  }, []);

  // Determine current page title
  const getPageMeta = (pathname: string) => {
    switch (pathname) {
      case '/':
        return { title: 'Overview Dashboard', category: 'Dashboard' };
      case '/targets':
        return { title: 'Target Applications', category: 'Scope Management' };
      case '/scanner':
        return { title: 'Security Scanner', category: 'Assessment Engine' };
      case '/vulnerabilities':
        return { title: 'Vulnerabilities Inventory', category: 'Findings & Triage' };
      case '/ai-analysis':
        return { title: 'AI Security Assistant', category: 'AI Intelligence' };
      case '/evidence':
        return { title: 'Evidence Center', category: 'Reproducibility & Proof' };
      case '/analytics':
        return { title: 'Security Analytics & Metrics', category: 'Executive KPI' };
      case '/reports':
        return { title: 'Security Assessment Reports', category: 'Deliverables' };
      case '/settings':
        return { title: 'Platform Settings', category: 'Configuration' };
      case '/test-cases':
        return { title: 'Reproducible Test Cases', category: 'Validation' };
      case '/ml-training':
        return { title: 'Machine Learning Models', category: 'Advisory Models' };
      default:
        return { title: 'SentinelAI', category: 'Security' };
    }
  };

  const pageMeta = getPageMeta(location.pathname);

  const handleSearchSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (quickSearch.trim()) {
      navigate(`/vulnerabilities?search=${encodeURIComponent(quickSearch.trim())}`);
      setQuickSearch('');
    }
  };

  const handleSignOut = async () => {
    try {
      await authService.logout();
      navigate('/auth');
    } catch {
      showToast('error', 'Sign Out Incomplete', 'Your local session was cleared, but the server could not confirm token revocation.');
      navigate('/auth');
    } finally {
      setOpenMenu(null);
    }
  };

  const toggleDemoData = () => {
    const nextValue = !includeDemoData;
    localStorage.setItem('sentinel_include_demo', String(nextValue));
    setIncludeDemoData(nextValue);
    window.location.reload();
  };

  const resetDemoData = async () => {
    if (!window.confirm('Reset the seeded demo records? Actual scans and findings will be preserved.')) return;
    setDemoResetBusy(true);
    try {
      const response = await apiClient.post<{ preservedTargetsWithRealActivity: number }>('/api/demo/reset');
      showToast(
        'success',
        'Demo data reset',
        `${response.data.preservedTargetsWithRealActivity} demo target(s) with actual activity were preserved.`
      );
      window.location.reload();
    } catch (error: unknown) {
      showToast('error', 'Demo reset failed', getApiErrorMessage(error));
    } finally {
      setDemoResetBusy(false);
    }
  };

  return (
    <header className="sticky top-0 z-20 flex h-16 w-full items-center justify-between border-b border-slate-800 bg-sentinel-bg/80 px-4 sm:px-6 backdrop-blur-md">
      {/* Left: Mobile Toggle & Breadcrumbs */}
      <div className="flex items-center gap-3">
        <button
          onClick={onMobileMenuToggle}
          className="lg:hidden rounded-lg p-2 text-slate-400 hover:bg-slate-800 hover:text-white"
          type="button"
          aria-label="Open navigation menu"
        >
          <Menu className="h-5 w-5" />
        </button>

        <div className="hidden sm:flex flex-col">
          <div className="flex items-center gap-1.5 text-[11px] font-medium text-slate-400">
            <span>SentinelAI</span>
            <ChevronRight className="h-3 w-3 text-slate-600" />
            <span className="text-slate-400">{pageMeta.category}</span>
          </div>
          <h1 className="text-sm sm:text-base font-semibold text-white tracking-wide">{pageMeta.title}</h1>
        </div>
      </div>

      {/* Middle: Global Quick Search */}
      <div className="hidden md:flex flex-1 max-w-md mx-6">
        <form onSubmit={handleSearchSubmit} className="relative w-full">
          <Search className="absolute left-3.5 top-2.5 h-4 w-4 text-slate-500" />
          <input
            type="text"
            value={quickSearch}
            onChange={(e) => setQuickSearch(e.target.value)}
            placeholder="Search findings (e.g. SQL Injection, XSS, HSTS)..."
            className="w-full rounded-lg bg-slate-900/90 border border-slate-800 py-1.5 pl-10 pr-4 text-xs text-slate-200 placeholder-slate-500 focus:border-blue-500 focus:outline-none focus:ring-1 focus:ring-blue-500 transition-colors"
          />
          <kbd className="absolute right-2.5 top-2 rounded bg-slate-800 px-1.5 py-0.5 text-[10px] font-mono text-slate-400 border border-slate-700">
            ↵
          </kbd>
        </form>
      </div>

      {/* Right Actions */}
      <div className="flex items-center gap-2.5 sm:gap-3">
        {/* Authorization reminder */}
        <div className="hidden xl:flex items-center gap-1.5 rounded-full border border-blue-500/20 bg-blue-500/10 px-3 py-1 text-xs font-medium text-blue-300">
          <ShieldCheck className="h-3.5 w-3.5 text-blue-400" />
          <span>Authorized Scans Only</span>
        </div>

        {/* AI Quick Launcher */}
        <button
          onClick={() => navigate('/ai-analysis')}
          title="Open AI Security Assistant"
          className="flex items-center gap-1 rounded-lg border border-purple-500/30 bg-purple-500/10 px-2.5 py-1.5 text-xs font-semibold text-purple-300 hover:bg-purple-500/20 transition-colors shadow-glow-purple"
          type="button"
        >
          <Sparkles className="h-3.5 w-3.5 text-purple-400" />
          <span className="hidden sm:inline">Ask AI</span>
        </button>

        {/* Theme toggle */}
        <button
          type="button"
          onClick={toggleTheme}
          className="rounded-lg border border-slate-800 bg-slate-900/80 p-2 text-slate-400 transition-colors hover:bg-slate-800 hover:text-slate-100"
          aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} mode`}
          title={`Switch to ${theme === 'dark' ? 'light' : 'dark'} mode`}
          aria-pressed={theme === 'dark'}
        >
          {theme === 'dark' ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
        </button>

        {/* Notifications Popover */}
        <div ref={notificationsRef} className="relative">
          <button
            onClick={() => {
              const nextVisibility = !showNotifications;
              setOpenMenu(nextVisibility ? { kind: 'notifications', pathname: location.pathname } : null);
              if (nextVisibility) void loadRecentScans();
            }}
            className="relative rounded-lg border border-slate-800 bg-slate-900/80 p-2 text-slate-400 hover:bg-slate-800 hover:text-white transition-colors"
            type="button"
            aria-label="Notifications"
          >
            <Bell className="h-4 w-4" />
            {!!recentScans?.length && (
              <span className="absolute -top-1 -right-1 min-w-4 rounded-full bg-blue-600 px-1 text-[9px] leading-4 text-white ring-2 ring-sentinel-bg">
                {recentScans.length}
              </span>
            )}
          </button>

          {showNotifications && (
            <div className="absolute right-0 mt-2 w-80 max-w-[calc(100vw-2rem)] rounded-xl border border-slate-800 bg-slate-900 p-4 shadow-2xl z-50">
              <div className="flex items-center justify-between pb-2 border-b border-slate-800">
                <span className="text-xs font-bold uppercase tracking-wider text-white">Recent scans</span>
                <button
                  type="button"
                  onClick={() => void loadRecentScans()}
                  className="text-[10px] font-semibold text-blue-300 hover:text-blue-200"
                >
                  Refresh
                </button>
              </div>
              {notificationsLoading ? (
                <p className="mt-3 text-xs text-slate-400">Loading recent scans...</p>
              ) : notificationsError ? (
                <div className="mt-3 space-y-2">
                  <p role="alert" className="text-xs text-rose-300">{notificationsError}</p>
                  <button type="button" onClick={() => void loadRecentScans()} className="text-xs text-blue-300 hover:text-blue-200">Try again</button>
                </div>
              ) : recentScans?.length ? (
                <div className="mt-3 max-h-72 space-y-2 overflow-y-auto">
                  {recentScans.slice(0, 5).map((scan) => (
                    <div key={scan.id} className="rounded-lg border border-slate-800/80 bg-slate-950/50 p-2.5">
                      <p className="text-[11px] font-semibold text-slate-200">Assessment completed</p>
                      <p className="mt-1 text-xs text-slate-300">
                        HTTP {scan.httpStatus ?? 'unavailable'} · {scan.findingCount} findings
                      </p>
                      <p className="mt-1 text-[10px] text-slate-500">
                        Target {scan.targetId.slice(0, 8)} · {new Date(scan.startedAt).toLocaleString()}
                      </p>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="mt-3 text-xs text-slate-400">No scans recorded yet.</p>
              )}
            </div>
          )}
        </div>

        {/* User Profile */}
        <div ref={profileMenuRef} className="relative">
          <button
            onClick={() => {
              setOpenMenu(showProfileMenu ? null : { kind: 'profile', pathname: location.pathname });
            }}
            className="flex items-center gap-2 rounded-lg border border-slate-800 bg-slate-900/80 p-1.5 pr-2.5 hover:border-slate-700 transition-colors"
            type="button"
          >
            <div className="flex h-7 w-7 items-center justify-center rounded-md bg-gradient-to-tr from-blue-600 to-indigo-600 text-white text-xs font-bold">
              {(currentUser?.name || 'D').charAt(0).toUpperCase()}
            </div>
            <div className="hidden lg:flex flex-col text-left">
              <span className="text-xs font-semibold text-white leading-none">{currentUser?.name || 'Demo Mode'}</span>
              <span className="text-[10px] text-slate-400 leading-tight mt-0.5">{currentUser?.role?.split(' ')[0] || 'Guest access'}</span>
            </div>
          </button>

          {showProfileMenu && (
            <div className="absolute right-0 mt-2 w-56 rounded-xl border border-slate-800 bg-slate-900 p-3 shadow-2xl z-50">
              <div className="pb-2 border-b border-slate-800">
                <p className="text-xs font-bold text-white">{currentUser?.name || 'Demo Mode'}</p>
                <p className="text-[11px] text-slate-400 truncate">{currentUser?.email || 'No account signed in'}</p>
                {currentUser?.organization && (
                  <span className="mt-1 inline-block rounded bg-blue-500/10 px-1.5 py-0.5 text-[10px] font-medium text-blue-400 border border-blue-500/20">
                    {currentUser.organization}
                  </span>
                )}
              </div>
              <div className="mt-2 space-y-1">
                {demoStatus?.enabled && (
                  <>
                    <label className="flex items-center justify-between gap-3 rounded-lg px-2.5 py-2 text-xs text-slate-300">
                      <span>Include demo records</span>
                      <input
                        type="checkbox"
                        checked={includeDemoData}
                        onChange={toggleDemoData}
                        className="accent-cyan-500"
                      />
                    </label>
                    <p className="px-2.5 text-[10px] text-slate-500">
                      {demoStatus.targets} demo targets · {demoStatus.scans} simulated scans · {demoStatus.findings} sample findings
                    </p>
                    {demoStatus.canManage && (
                      <button
                        type="button"
                        onClick={() => void resetDemoData()}
                        disabled={demoResetBusy}
                        className="flex w-full items-center gap-2 rounded-lg px-2.5 py-1.5 text-left text-xs text-amber-200 hover:bg-amber-500/10 disabled:opacity-50"
                      >
                        <RotateCcw className="h-3.5 w-3.5" />
                        {demoResetBusy ? 'Resetting demo data…' : 'Reset demo data'}
                      </button>
                    )}
                  </>
                )}
                {demoStatusError && (
                  <p role="status" className="px-2.5 py-1 text-[10px] text-amber-200">
                    Demo controls unavailable: {demoStatusError}
                  </p>
                )}
                <button
                  onClick={() => {
                    navigate('/settings');
                    setOpenMenu(null);
                  }}
                  className="w-full text-left rounded-lg px-2.5 py-1.5 text-xs text-slate-300 hover:bg-slate-800 hover:text-white transition-colors"
                >
                  Account Settings
                </button>
                <button
                  onClick={() => {
                    navigate('/scanner');
                    setOpenMenu(null);
                  }}
                  className="w-full text-left rounded-lg px-2.5 py-1.5 text-xs text-slate-300 hover:bg-slate-800 hover:text-white transition-colors"
                >
                  Scanner Engine
                </button>
                {currentUser ? (
                  <button
                    onClick={handleSignOut}
                    className="flex w-full items-center justify-between gap-2 rounded-lg px-2.5 py-1.5 text-left text-xs text-rose-300 hover:bg-rose-500/10 hover:text-rose-200 transition-colors"
                    type="button"
                  >
                    <span>Sign out</span>
                    <LogOut className="h-3.5 w-3.5" />
                  </button>
                ) : (
                  <button
                    onClick={() => {
                      navigate('/auth');
                      setOpenMenu(null);
                    }}
                    className="flex w-full items-center justify-between gap-2 rounded-lg px-2.5 py-1.5 text-left text-xs text-cyan-300 hover:bg-cyan-500/10 hover:text-cyan-200 transition-colors"
                    type="button"
                  >
                    <span>Sign in</span>
                    <LogIn className="h-3.5 w-3.5" />
                  </button>
                )}
              </div>
            </div>
          )}
        </div>
      </div>
    </header>
  );
};
