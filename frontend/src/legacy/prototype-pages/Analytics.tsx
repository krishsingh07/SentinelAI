import React, { useState, useEffect } from 'react';
import {
  BarChart3,
  PieChart as PieIcon,
  TrendingUp,
  ShieldCheck,
  Percent,
  HelpCircle,
  Activity,
  CheckCircle2,
  AlertOctagon,
  Layers,
  ArrowRight
} from 'lucide-react';
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  PieChart,
  Pie,
  Cell,
  LineChart,
  Line,
  AreaChart,
  Area
} from 'recharts';
import { useApp } from '../context/AppContext';
import {
  analyticsService,
  SeverityCount,
  CategoryCount,
  ScanTimelinePoint,
  ResolutionMetrics
} from '../services/analyticsService';
import { AnalyticsMetrics } from '../types';
import { ChartCard } from '../components/common/ChartCard';
import { StatCard } from '../components/common/StatCard';

export const Analytics: React.FC = () => {
  const { targets, scans, vulnerabilities } = useApp();

  const [metrics, setMetrics] = useState<AnalyticsMetrics | null>(null);
  const [severityData, setSeverityData] = useState<SeverityCount[]>([]);
  const [categoryData, setCategoryData] = useState<CategoryCount[]>([]);
  const [timelineData, setTimelineData] = useState<ScanTimelinePoint[]>([]);
  const [statusData, setStatusData] = useState<ResolutionMetrics[]>([]);

  useEffect(() => {
    const loadAnalytics = async () => {
      const [m, sev, cat, time, stat] = await Promise.all([
        analyticsService.getMetrics(),
        analyticsService.getSeverityBreakdown(),
        analyticsService.getCategoryBreakdown(),
        analyticsService.getScanTimeline(),
        analyticsService.getStatusBreakdown()
      ]);
      setMetrics(m);
      setSeverityData(sev);
      setCategoryData(cat);
      setTimelineData(time);
      setStatusData(stat);
    };
    loadAnalytics();
  }, [targets, scans, vulnerabilities]);

  return (
    <div className="space-y-6">
      {/* Header */}
      <div>
        <div className="flex items-center gap-2">
          <h2 className="text-xl font-bold text-white tracking-wide">Security Analytics & Metrics</h2>
          <span className="rounded-full bg-blue-500/10 px-2.5 py-0.5 text-[10px] font-semibold text-blue-400 border border-blue-500/20">
            Audit KPIs
          </span>
        </div>
        <p className="text-xs text-slate-400 mt-1">
          Quantitative assessment metrics, reproducibility accuracy, false positive rates, and remediation velocity.
        </p>
      </div>

      {/* Primary Mathematical KPI Cards: Reproducibility & False Positive Rate with Explicit Formulas */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
        {/* Reproducibility Rate Card */}
        <div className="glass-card rounded-xl border border-indigo-500/30 p-5 bg-gradient-to-br from-indigo-950/20 to-slate-900 shadow-glow-purple">
          <div className="flex items-start justify-between">
            <div>
              <div className="flex items-center gap-2">
                <span className="flex h-7 w-7 items-center justify-center rounded-lg bg-indigo-500/20 text-indigo-400 border border-indigo-500/30">
                  <Percent className="h-4 w-4" />
                </span>
                <h3 className="text-sm font-bold text-white">Reproducibility Rate</h3>
              </div>
              <p className="text-xs text-slate-400 mt-1">
                Accuracy with which flagged findings can be reliably re-tested and confirmed.
              </p>
            </div>
            <div className="text-right">
              <span className="text-3xl font-extrabold text-indigo-400">
                {metrics ? `${metrics.reproducibilityRate}%` : '0%'}
              </span>
              <span className="block text-[11px] text-slate-400 mt-0.5">Confidence Index</span>
            </div>
          </div>

          {/* Formula Breakdown Callout */}
          <div className="mt-4 rounded-lg bg-slate-950/80 p-3.5 border border-indigo-900/40 text-xs font-mono space-y-2">
            <div className="flex items-center justify-between text-indigo-300 font-semibold border-b border-slate-800 pb-1.5">
              <span>Formula:</span>
              <span>(Reproduced Findings / Findings Retested) × 100</span>
            </div>
            <div className="flex items-center justify-between text-slate-300 text-[11px]">
              <span>Current Values:</span>
              <span>
                ({metrics?.reproducedFindings || 0} Reproduced / {metrics?.findingsRetested || 0} Retested) × 100
              </span>
            </div>
            <div className="text-[10px] text-slate-500 font-sans">
              * Handles zero denominators safely: If no findings have been retested yet, rate defaults gracefully to 0%.
            </div>
          </div>
        </div>

        {/* False Positive Rate Card */}
        <div className="glass-card rounded-xl border border-amber-500/30 p-5 bg-gradient-to-br from-amber-950/20 to-slate-900 shadow-glow-md">
          <div className="flex items-start justify-between">
            <div>
              <div className="flex items-center gap-2">
                <span className="flex h-7 w-7 items-center justify-center rounded-lg bg-amber-500/20 text-amber-400 border border-amber-500/30">
                  <Percent className="h-4 w-4" />
                </span>
                <h3 className="text-sm font-bold text-white">False Positive Rate</h3>
              </div>
              <p className="text-xs text-slate-400 mt-1">
                Ratio of verified incorrect or benign scanner detections among reviewed items.
              </p>
            </div>
            <div className="text-right">
              <span className="text-3xl font-extrabold text-amber-400">
                {metrics ? `${metrics.falsePositiveRate}%` : '0%'}
              </span>
              <span className="block text-[11px] text-slate-400 mt-0.5">Target &lt; 5%</span>
            </div>
          </div>

          {/* Formula Breakdown Callout */}
          <div className="mt-4 rounded-lg bg-slate-950/80 p-3.5 border border-amber-900/40 text-xs font-mono space-y-2">
            <div className="flex items-center justify-between text-amber-300 font-semibold border-b border-slate-800 pb-1.5">
              <span>Formula:</span>
              <span>(Confirmed False Positives / Total Findings Reviewed) × 100</span>
            </div>
            <div className="flex items-center justify-between text-slate-300 text-[11px]">
              <span>Current Values:</span>
              <span>
                ({metrics?.confirmedFalsePositives || 0} False Positives / {metrics?.findingsReviewed || 0} Reviewed) × 100
              </span>
            </div>
            <div className="text-[10px] text-slate-500 font-sans">
              * Handled safely against zero review states. Reflects manual validation triaged findings.
            </div>
          </div>
        </div>
      </div>

      {/* Charts Row 1: Severity Distribution & Category Breakdown */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Severity Bar Chart */}
        <ChartCard
          title="Vulnerabilities by Severity"
          subtitle="Count of active and resolved findings grouped by threat impact"
        >
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={severityData} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--sentinel-chart-grid)" vertical={false} />
                <XAxis dataKey="name" stroke="var(--sentinel-chart-axis)" fontSize={11} tickLine={false} />
                <YAxis stroke="var(--sentinel-chart-axis)" fontSize={11} tickLine={false} axisLine={false} />
                <Tooltip
                  content={({ active, payload }) => {
                    if (active && payload && payload.length) {
                      const data = payload[0].payload;
                      return (
                        <div className="rounded-lg border border-slate-800 bg-slate-900 p-2.5 text-xs text-white">
                          <span className="font-bold">{data.name}: </span>
                          <span>{data.count} Findings</span>
                        </div>
                      );
                    }
                    return null;
                  }}
                />
                <Bar dataKey="count" radius={[4, 4, 0, 0]}>
                  {severityData.map((entry, index) => (
                    <Cell key={`bar-${index}`} fill={entry.color} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </ChartCard>

        {/* Category Breakdown */}
        <ChartCard
          title="Vulnerabilities by Category (CWE)"
          subtitle="Top software flaw classifications across all monitored applications"
        >
          <div className="h-64 overflow-y-auto space-y-3 pr-2">
            {categoryData.map((cat) => (
              <div key={cat.name} className="space-y-1">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-semibold text-white">{cat.name}</span>
                  <span className="text-slate-400 font-mono">
                    {cat.count} finding{cat.count === 1 ? '' : 's'} ({cat.percentage}%)
                  </span>
                </div>
                <div className="h-2 w-full rounded-full bg-slate-950 border border-slate-800 overflow-hidden">
                  <div
                    className="h-full bg-gradient-to-r from-blue-500 to-indigo-500 rounded-full"
                    style={{ width: `${cat.percentage}%` }}
                  />
                </div>
              </div>
            ))}
          </div>
        </ChartCard>
      </div>

      {/* Charts Row 2: Scan Activity Over Time & Resolution Status */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Scan Activity Timeline */}
        <ChartCard
          title="Assessment Cadence & Findings Velocity"
          subtitle="Frequency of scans executed versus new vulnerabilities surfaced"
          className="lg:col-span-2"
        >
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={timelineData} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--sentinel-chart-grid)" vertical={false} />
                <XAxis dataKey="date" stroke="var(--sentinel-chart-axis)" fontSize={11} tickLine={false} />
                <YAxis stroke="var(--sentinel-chart-axis)" fontSize={11} tickLine={false} axisLine={false} />
                <Tooltip
                  content={({ active, payload, label }) => {
                    if (active && payload && payload.length) {
                      return (
                        <div className="rounded-lg border border-slate-800 bg-slate-900 p-2.5 text-xs text-white space-y-1">
                          <p className="font-bold">{label}</p>
                          <p className="text-blue-400">Findings: {payload[0]?.value}</p>
                          <p className="text-purple-400">Scans: {payload[1]?.value}</p>
                        </div>
                      );
                    }
                    return null;
                  }}
                />
                <Line
                  type="monotone"
                  dataKey="findings"
                  stroke="#3B82F6"
                  strokeWidth={2}
                  dot={{ r: 3, fill: '#3B82F6' }}
                />
                <Line
                  type="monotone"
                  dataKey="scans"
                  stroke="#A855F7"
                  strokeWidth={2}
                  dot={{ r: 3, fill: '#A855F7' }}
                />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </ChartCard>

        {/* Resolved vs Unresolved Status */}
        <ChartCard
          title="Triage & Resolution Lifecycle"
          subtitle="Findings distribution across lifecycle phases"
          className="lg:col-span-1"
        >
          <div className="h-64 flex flex-col justify-between">
            <ResponsiveContainer width="100%" height={170}>
              <PieChart>
                <Pie
                  data={statusData}
                  cx="50%"
                  cy="50%"
                  innerRadius={45}
                  outerRadius={70}
                  paddingAngle={3}
                  dataKey="count"
                >
                  {statusData.map((entry, index) => (
                    <Cell key={`status-cell-${index}`} fill={entry.color} stroke="var(--sentinel-chart-surface)" strokeWidth={2} />
                  ))}
                </Pie>
                <Tooltip
                  content={({ active, payload }) => {
                    if (active && payload && payload.length) {
                      const data = payload[0].payload;
                      return (
                        <div className="rounded-lg border border-slate-800 bg-slate-900 p-2 text-xs text-white">
                          <span className="font-bold">{data.status}: </span>
                          <span>{data.count}</span>
                        </div>
                      );
                    }
                    return null;
                  }}
                />
              </PieChart>
            </ResponsiveContainer>

            <div className="grid grid-cols-2 gap-2 text-xs border-t border-slate-800 pt-2">
              {statusData.map((st) => (
                <div key={st.status} className="flex items-center justify-between text-[11px]">
                  <div className="flex items-center gap-1.5 text-slate-300">
                    <span className="h-2 w-2 rounded-full" style={{ backgroundColor: st.color }} />
                    {st.status}
                  </div>
                  <span className="font-bold text-white">{st.count}</span>
                </div>
              ))}
            </div>
          </div>
        </ChartCard>
      </div>
    </div>
  );
};
