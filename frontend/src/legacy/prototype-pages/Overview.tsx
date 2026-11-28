import React, { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Target,
  Radar,
  ShieldAlert,
  AlertOctagon,
  CheckCircle2,
  ShieldCheck,
  ArrowRight,
  Plus,
  Play,
  Sparkles,
  FileText,
  Activity,
  Layers
} from 'lucide-react';
import {
  ResponsiveContainer,
  PieChart,
  Pie,
  Cell,
  Tooltip,
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid
} from 'recharts';
import { useApp } from '../context/AppContext';
import { analyticsService, SeverityCount, ScanTimelinePoint } from '../services/analyticsService';
import { StatCard } from '../components/common/StatCard';
import { ChartCard } from '../components/common/ChartCard';
import { SeverityBadge } from '../components/common/SeverityBadge';
import { StatusBadge } from '../components/common/StatusBadge';
import { AnalyticsMetrics } from '../types';

export const Overview: React.FC = () => {
  const navigate = useNavigate();
  const { targets, scans, vulnerabilities } = useApp();

  const [metrics, setMetrics] = useState<AnalyticsMetrics | null>(null);
  const [severityData, setSeverityData] = useState<SeverityCount[]>([]);
  const [timelineData, setTimelineData] = useState<ScanTimelinePoint[]>([]);

  useEffect(() => {
    const loadDashboardData = async () => {
      const [m, sev, time] = await Promise.all([
        analyticsService.getMetrics(),
        analyticsService.getSeverityBreakdown(),
        analyticsService.getScanTimeline()
      ]);
      setMetrics(m);
      setSeverityData(sev);
      setTimelineData(time);
    };
    loadDashboardData();
  }, [targets, scans, vulnerabilities]);

  const recentScans = scans.slice(0, 4);
  const topVulnerabilities = vulnerabilities.slice(0, 5);

  return (
    <div className="space-y-6">
      {/* Top Welcome / Hero Banner */}
      <div className="relative overflow-hidden rounded-2xl border border-slate-800 bg-gradient-to-r from-slate-900 via-[#0E172B] to-[#121435] p-6 shadow-xl">
        <div className="relative z-10 flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div>
            <div className="flex items-center gap-2">
              <span className="rounded-md bg-blue-500/10 px-2.5 py-1 text-xs font-semibold text-blue-400 border border-blue-500/20">
                ENTERPRISE POSTURE
              </span>
              <span className="text-xs text-slate-400">DEMO ENVIRONMENT</span>
            </div>
            <h2 className="mt-2 text-2xl font-bold tracking-tight text-white sm:text-3xl">
              Web Application Security Assessment Center
            </h2>
            <p className="mt-1 max-w-2xl text-xs sm:text-sm text-slate-400">
              Continuous passive security monitoring, automated OWASP Top 10 auditing, reproducible proof-of-concept evidence, and AI remediation intelligence.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <button
              onClick={() => navigate('/scanner')}
              className="flex items-center gap-2 rounded-xl bg-blue-600 px-4 py-2.5 text-xs sm:text-sm font-semibold text-white shadow-glow-sm hover:bg-blue-500 transition-all"
            >
              <Play className="h-4 w-4" />
              Launch Scan
            </button>
            <button
              onClick={() => navigate('/targets')}
              className="flex items-center gap-2 rounded-xl border border-slate-700 bg-slate-800/80 px-3.5 py-2.5 text-xs sm:text-sm font-medium text-slate-200 hover:bg-slate-700 hover:text-white transition-all"
            >
              <Plus className="h-4 w-4" />
              Add Target
            </button>
            <button
              onClick={() => navigate('/ai-analysis')}
              className="flex items-center gap-2 rounded-xl border border-purple-500/30 bg-purple-500/10 px-3.5 py-2.5 text-xs sm:text-sm font-medium text-purple-300 hover:bg-purple-500/20 transition-all"
            >
              <Sparkles className="h-4 w-4 text-purple-400" />
              Ask AI
            </button>
          </div>
        </div>
      </div>

      {/* KPI Stat Cards Grid */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6 gap-4">
        <StatCard
          title="Total Targets"
          value={metrics?.totalTargets || targets.length}
          subValue="Applications"
          icon={Target}
          color="blue"
          onClick={() => navigate('/targets')}
        />
        <StatCard
          title="Total Scans"
          value={metrics?.totalScans || scans.length}
          subValue="Completed"
          icon={Radar}
          color="cyan"
          onClick={() => navigate('/scanner')}
        />
        <StatCard
          title="Vulnerabilities"
          value={metrics?.totalFindings || vulnerabilities.length}
          subValue="Identified"
          icon={ShieldAlert}
          color="amber"
          onClick={() => navigate('/vulnerabilities')}
        />
        <StatCard
          title="Critical Issues"
          value={metrics?.criticalFindings || 0}
          subValue="Immediate action"
          icon={AlertOctagon}
          color="rose"
          badge="High Priority"
          onClick={() => navigate('/vulnerabilities?severity=critical')}
        />
        <StatCard
          title="Resolved"
          value={metrics?.resolvedFindings || 0}
          subValue="Remediated"
          icon={CheckCircle2}
          color="emerald"
          onClick={() => navigate('/vulnerabilities?status=resolved')}
        />
        <StatCard
          title="Security Score"
          value={`${metrics?.securityScore || 85}/100`}
          subValue={metrics && metrics.securityScore > 75 ? 'Good Posture' : 'Needs Review'}
          icon={ShieldCheck}
          color={metrics && metrics.securityScore > 75 ? 'purple' : 'rose'}
          onClick={() => navigate('/analytics')}
        />
      </div>

      {/* Charts Row */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Vulnerability Severity Distribution */}
        <ChartCard
          title="Vulnerability Severity Breakdown"
          subtitle="Distribution of identified findings across severity tiers"
          action={
            <button
              onClick={() => navigate('/vulnerabilities')}
              className="text-xs text-blue-400 hover:text-blue-300 flex items-center gap-1 font-medium"
            >
              View all <ArrowRight className="h-3.5 w-3.5" />
            </button>
          }
          className="lg:col-span-1"
        >
          <div className="h-64 flex flex-col justify-between">
            <ResponsiveContainer width="100%" height={180}>
              <PieChart>
                <Pie
                  data={severityData}
                  cx="50%"
                  cy="50%"
                  innerRadius={50}
                  outerRadius={75}
                  paddingAngle={4}
                  dataKey="count"
                >
                  {severityData.map((entry, index) => (
                    <Cell key={`cell-${index}`} fill={entry.color} stroke="var(--sentinel-chart-surface)" strokeWidth={2} />
                  ))}
                </Pie>
                <Tooltip
                  content={({ active, payload }) => {
                    if (active && payload && payload.length) {
                      const data = payload[0].payload;
                      return (
                        <div className="rounded-lg border border-slate-800 bg-slate-900 p-2.5 shadow-xl text-xs">
                          <span className="font-semibold text-white">{data.name}: </span>
                          <span className="text-slate-300">{data.count} finding{data.count === 1 ? '' : 's'}</span>
                        </div>
                      );
                    }
                    return null;
                  }}
                />
              </PieChart>
            </ResponsiveContainer>

            {/* Severity Legend */}
            <div className="grid grid-cols-3 sm:grid-cols-5 gap-2 pt-2 border-t border-slate-800/60 text-center">
              {severityData.map((s) => (
                <div key={s.name} className="flex flex-col items-center">
                  <div className="flex items-center gap-1.5 text-[11px] text-slate-400">
                    <span className="h-2 w-2 rounded-full" style={{ backgroundColor: s.color }} />
                    {s.name}
                  </div>
                  <span className="text-xs font-bold text-white mt-0.5">{s.count}</span>
                </div>
              ))}
            </div>
          </div>
        </ChartCard>

        {/* Scan Activity & Detection Timeline */}
        <ChartCard
          title="Security Assessment Activity Timeline"
          subtitle="Audit cadence and security findings discovered over time"
          action={
            <span className="text-xs text-slate-400 font-medium">Last 7 Days (Demo)</span>
          }
          className="lg:col-span-2"
        >
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={timelineData} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                <defs>
                  <linearGradient id="colorFindings" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#3B82F6" stopOpacity={0.35} />
                    <stop offset="95%" stopColor="#3B82F6" stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="colorScans" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#8B5CF6" stopOpacity={0.3} />
                    <stop offset="95%" stopColor="#8B5CF6" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--sentinel-chart-grid)" vertical={false} />
                <XAxis dataKey="date" stroke="var(--sentinel-chart-axis)" fontSize={11} tickLine={false} />
                <YAxis stroke="var(--sentinel-chart-axis)" fontSize={11} tickLine={false} axisLine={false} />
                <Tooltip
                  content={({ active, payload, label }) => {
                    if (active && payload && payload.length) {
                      return (
                        <div className="rounded-lg border border-slate-800 bg-slate-900 p-2.5 shadow-xl text-xs space-y-1">
                          <p className="font-semibold text-white">{label}</p>
                          <p className="text-blue-400">Findings: {payload[0]?.value}</p>
                          <p className="text-purple-400">Scans: {payload[1]?.value}</p>
                        </div>
                      );
                    }
                    return null;
                  }}
                />
                <Area
                  type="monotone"
                  dataKey="findings"
                  stroke="#3B82F6"
                  strokeWidth={2}
                  fillOpacity={1}
                  fill="url(#colorFindings)"
                />
                <Area
                  type="monotone"
                  dataKey="scans"
                  stroke="#8B5CF6"
                  strokeWidth={2}
                  fillOpacity={1}
                  fill="url(#colorScans)"
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </ChartCard>
      </div>

      {/* Tables Row: Recent Scans & Top Vulnerabilities */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Recent Scans */}
        <div className="glass-card rounded-xl border border-slate-800/80 p-5">
          <div className="flex items-center justify-between pb-4 border-b border-slate-800/60">
            <div>
              <h3 className="text-sm font-semibold text-white">Recent Security Scans</h3>
              <p className="text-xs text-slate-400 mt-0.5">Automated passive audit runs</p>
            </div>
            <button
              onClick={() => navigate('/scanner')}
              className="text-xs text-blue-400 hover:text-blue-300 font-medium flex items-center gap-1"
            >
              Scan history <ArrowRight className="h-3.5 w-3.5" />
            </button>
          </div>

          <div className="mt-4 space-y-3">
            {recentScans.map((scan) => (
              <div
                key={scan.id}
                onClick={() => navigate('/scanner')}
                className="flex items-center justify-between rounded-lg bg-slate-950/40 border border-slate-800/60 p-3 hover:border-slate-700/80 hover:bg-slate-900/60 transition-all cursor-pointer"
              >
                <div className="flex items-center gap-3">
                  <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-blue-500/10 text-blue-400 border border-blue-500/20">
                    <Radar className="h-4 w-4" />
                  </div>
                  <div>
                    <h4 className="text-xs font-semibold text-white truncate max-w-[200px] sm:max-w-xs">
                      {scan.targetName}
                    </h4>
                    <span className="text-[11px] text-slate-400 capitalize">
                      {scan.scanType.replace(/_/g, ' ')} • {scan.startTime.split(' ')[0]}
                    </span>
                  </div>
                </div>

                <div className="flex items-center gap-2">
                  <div className="flex items-center gap-1.5 text-xs font-medium">
                    {scan.findingsCount.critical > 0 && (
                      <span className="rounded bg-rose-500/20 px-1.5 py-0.5 text-[10px] text-rose-300 font-bold border border-rose-500/30">
                        {scan.findingsCount.critical} Crit
                      </span>
                    )}
                    {scan.findingsCount.high > 0 && (
                      <span className="rounded bg-orange-500/20 px-1.5 py-0.5 text-[10px] text-orange-300 font-bold border border-orange-500/30">
                        {scan.findingsCount.high} High
                      </span>
                    )}
                    {scan.findingsCount.medium > 0 && (
                      <span className="rounded bg-amber-500/20 px-1.5 py-0.5 text-[10px] text-amber-300 font-bold border border-amber-500/30">
                        {scan.findingsCount.medium} Med
                      </span>
                    )}
                  </div>
                  <span className="rounded-full bg-emerald-500/10 px-2 py-0.5 text-[10px] font-semibold text-emerald-400 border border-emerald-500/20">
                    Done
                  </span>
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* Priority Vulnerabilities */}
        <div className="glass-card rounded-xl border border-slate-800/80 p-5">
          <div className="flex items-center justify-between pb-4 border-b border-slate-800/60">
            <div>
              <h3 className="text-sm font-semibold text-white">Critical & High Vulnerabilities</h3>
              <p className="text-xs text-slate-400 mt-0.5">Findings requiring triage & validation</p>
            </div>
            <button
              onClick={() => navigate('/vulnerabilities')}
              className="text-xs text-blue-400 hover:text-blue-300 font-medium flex items-center gap-1"
            >
              All findings <ArrowRight className="h-3.5 w-3.5" />
            </button>
          </div>

          <div className="mt-4 space-y-3">
            {topVulnerabilities.map((vuln) => (
              <div
                key={vuln.id}
                onClick={() => navigate('/vulnerabilities')}
                className="flex items-center justify-between rounded-lg bg-slate-950/40 border border-slate-800/60 p-3 hover:border-slate-700/80 hover:bg-slate-900/60 transition-all cursor-pointer"
              >
                <div className="flex items-start gap-2.5 min-w-0 pr-2">
                  <div className="pt-0.5">
                    <SeverityBadge severity={vuln.severity} size="sm" />
                  </div>
                  <div className="min-w-0">
                    <h4 className="text-xs font-semibold text-white truncate max-w-[220px] sm:max-w-sm">
                      {vuln.name}
                    </h4>
                    <p className="text-[11px] text-slate-400 truncate">
                      {vuln.targetName} • <span className="font-mono text-slate-400">{vuln.cwe}</span>
                    </p>
                  </div>
                </div>

                <div className="shrink-0 flex items-center gap-2">
                  <StatusBadge status={vuln.status} size="sm" />
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
};
