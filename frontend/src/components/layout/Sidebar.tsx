import React from 'react';
import { NavLink } from 'react-router-dom';
import {
  LayoutDashboard,
  Target,
  Radar,
  ShieldAlert,
  Bot,
  FileText,
  Settings,
  BrainCircuit,
  ChevronLeft,
  ChevronRight,
  ClipboardCheck
} from 'lucide-react';
import { SentinelLogo } from '../common/SentinelLogo';

interface SidebarProps {
  collapsed: boolean;
  onToggle: () => void;
}

export const Sidebar: React.FC<SidebarProps> = ({ collapsed, onToggle }) => {
  const navItems = [
    { name: 'Dashboard', to: '/', icon: LayoutDashboard },
    { name: 'Targets', to: '/targets', icon: Target },
    { name: 'Security Scanner', to: '/scanner', icon: Radar },
    { name: 'Vulnerabilities', to: '/vulnerabilities', icon: ShieldAlert },
    { name: 'Test Cases', to: '/test-cases', icon: ClipboardCheck },
    { name: 'AI Assistant', to: '/ai-analysis', icon: Bot, isAIBadge: true },
    { name: 'Machine Learning Models', to: '/ml-training', icon: BrainCircuit },
    { name: 'Reports', to: '/reports', icon: FileText },
    { name: 'Settings', to: '/settings', icon: Settings },
  ];

  return (
    <aside
      className={`fixed left-0 top-0 z-30 flex h-screen flex-col border-r border-slate-800 bg-sentinel-darkest transition-all duration-300 ${
        collapsed ? 'w-20' : 'w-64'
      }`}
    >
      {/* Brand Header */}
      <div className="flex h-16 items-center justify-between px-4 border-b border-slate-800/80">
        <NavLink to="/" className="flex items-center overflow-hidden">
          <div className="flex items-center gap-2.5">
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl border border-cyan-400/30 bg-slate-950/80 shadow-[0_0_16px_rgba(34,211,238,0.18)]">
              <SentinelLogo compact />
            </div>
            {!collapsed && (
              <div className="flex flex-col leading-none">
                <span className="text-xs font-black uppercase tracking-[0.18em] text-white">SENTINEL</span>
                <span className="text-[10px] font-semibold uppercase tracking-[0.22em] text-cyan-300">AI</span>
              </div>
            )}
          </div>
        </NavLink>
        <button
          onClick={onToggle}
          className="hidden sm:flex h-7 w-7 items-center justify-center rounded-lg border border-slate-800 bg-slate-900 text-slate-400 hover:text-white hover:border-slate-700 transition-colors"
          type="button"
          aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
        >
          {collapsed ? <ChevronRight className="h-4 w-4" /> : <ChevronLeft className="h-4 w-4" />}
        </button>
      </div>

      {/* Navigation Links */}
      <nav className="flex-1 space-y-1.5 overflow-y-auto px-3 py-4">
        {navItems.map((item) => {
          const Icon = item.icon;
          return (
            <NavLink
              key={item.to}
              to={item.to}
              end={item.to === '/'}
              className={({ isActive }) =>
                `group relative flex items-center gap-3.5 rounded-lg px-3 py-2.5 text-xs sm:text-sm font-medium transition-all ${
                  isActive
                    ? 'bg-blue-600/15 text-blue-400 border border-blue-500/30'
                    : 'text-slate-400 hover:bg-slate-900/60 hover:text-slate-200'
                } ${collapsed ? 'justify-center' : ''}`
              }
              title={collapsed ? item.name : undefined}
            >
              <Icon className="h-5 w-5 shrink-0 transition-transform group-hover:scale-105" />
              {!collapsed && (
                <span className="truncate flex-1">{item.name}</span>
              )}

              {!collapsed && item.isAIBadge && (
                <span className="rounded-full bg-purple-500/20 px-2 py-0.5 text-[10px] font-semibold text-purple-300 border border-purple-500/30">
                  AI
                </span>
              )}
            </NavLink>
          );
        })}
      </nav>

      {/* Bottom Status Card */}
      <div className="p-3 border-t border-slate-800/80">
        {!collapsed ? (
          <div className="rounded-xl border border-blue-900/40 bg-blue-950/20 p-3">
            <div className="flex items-center justify-between">
              <span className="text-[11px] font-bold text-blue-400 uppercase tracking-wider">Demo Environment</span>
              <span className="h-2 w-2 rounded-full bg-emerald-400 animate-ping" />
            </div>
            <p className="mt-1 text-[11px] text-slate-400 leading-tight">
              Live scanner checks require recorded authorization. Demo targets run simulated checks without network access.
            </p>
          </div>
        ) : (
          <div className="flex justify-center" title="Demo Environment Active">
            <span className="h-2.5 w-2.5 rounded-full bg-emerald-400" />
          </div>
        )}
      </div>
    </aside>
  );
};
