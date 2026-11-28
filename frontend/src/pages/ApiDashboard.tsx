import { useEffect, useState } from 'react';
import { Bar, BarChart, CartesianGrid, Cell, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { Activity, AlertTriangle, BrainCircuit, FileCheck2, Radar, ShieldAlert, ShieldCheck, Sparkles, Target } from 'lucide-react';
import { apiClient } from '../services/apiClient';
import { getApiErrorMessage } from '../services/apiErrors';

interface DashboardData {
  targetCount: number;
  totalScans: number;
  totalVulnerabilities: number;
  severity: Record<string, number>;
  findingsRetested: number;
  reproducedFindings: number;
  reproducibilityRate: number | null;
  findingsReviewed: number;
  confirmedFalsePositives: number;
  falsePositiveRate: number | null;
  recentScans: Array<{
    id: string;
    targetId: string;
    targetName?: string | null;
    targetUrl?: string | null;
    startedAt: string;
    httpStatus: number | null;
    findingCount: number;
    criticalCount?: number;
    highCount?: number;
    mediumCount?: number;
    lowCount?: number;
    label: string;
  }>;
  baseline: { label: string; scannerFindings: number };
  proposed: { label: string; findingsWithRetest: number; reviewedFindings: number; recordedRetests: number };
  comparisonNote: string;
  latestRiskPrediction: {
    id: string;
    predictedRisk: string;
    createdAt: string;
    source: string;
    sourceScanId: string | null;
    targetName: string | null;
    isDemo: boolean;
    classProbabilities?: Record<string, number>;
    note?: string;
  } | null;
  riskPredictionDistribution: Record<string, number>;
}

const severityColors: Record<string, string> = {
  critical: '#ef4444',
  high: '#f97316',
  medium: '#f59e0b',
  low: '#3b82f6',
  informational: '#06b6d4',
};

export function ApiDashboard() {
  const [data, setData] = useState<DashboardData | null>(null);
  const [error, setError] = useState('');

  useEffect(() => {
    apiClient.get<DashboardData>('/api/analytics/overview')
      .then((response) => setData(response.data))
      .catch((cause: unknown) => setError(getApiErrorMessage(cause)));
  }, []);

  if (error) return <ErrorPanel message={error} />;
  if (!data) return <p className="text-sm text-slate-400">Loading dashboard from the assessment database...</p>;

  const severityRows = Object.entries(data.severity).map(([name, count]) => ({ name, count }));
  const recentScanChartData = data.recentScans.map((scan, index) => {
    const targetName = scan.targetName?.trim();
    const targetLabel = targetName && !isUuid(targetName)
      ? targetName
      : getTargetDomain(scan.targetUrl) || '';
    return {
      ...scan,
      targetLabel,
      displayLabel: targetLabel
        ? truncateLabel(targetLabel, 13)
        : `Scan ${String(index + 1).padStart(2, '0')}`,
    };
  });
  const cards = [
    { title: 'Total targets', value: data.targetCount, icon: Target },
    { title: 'Total scans', value: data.totalScans, icon: Radar },
    { title: 'Vulnerabilities', value: data.totalVulnerabilities, icon: ShieldAlert },
    { title: 'Retested findings', value: data.findingsRetested, icon: FileCheck2 },
  ];

  return (
    <div className="space-y-6">
      <PageHeading title="Security Assessment Dashboard" description="Live counts and assessment history loaded from the FastAPI database." />
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {cards.map(({ title, value, icon: Icon }) => (
          <section key={title} className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
            <div className="flex items-center justify-between text-slate-400"><span>{title}</span><Icon className="h-5 w-5 text-cyan-400" /></div>
            <p className="mt-3 text-3xl font-semibold text-white">{value}</p>
          </section>
        ))}
      </div>
      <div className="grid gap-5 lg:grid-cols-2">
        <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <h3 className="font-semibold text-white">Severity distribution</h3>
          <div className="mt-4 h-64">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie data={severityRows} dataKey="count" nameKey="name" innerRadius={55} outerRadius={90}>
                  {severityRows.map((entry) => <Cell key={entry.name} fill={severityColors[entry.name] || '#64748b'} />)}
                </Pie>
                <Tooltip contentStyle={{ backgroundColor: 'var(--sentinel-tooltip-bg)', borderColor: 'var(--sentinel-border-css)', color: 'var(--sentinel-tooltip-text)' }} />
              </PieChart>
            </ResponsiveContainer>
          </div>
          <div className="grid grid-cols-2 gap-2 text-sm text-slate-300">
            {severityRows.map((item) => <div key={item.name} className="flex justify-between"><span className="capitalize">{item.name}</span><strong>{item.count}</strong></div>)}
          </div>
        </section>
        <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <h3 className="font-semibold text-white">Quality metrics</h3>
          <div className="mt-5 grid gap-4 sm:grid-cols-2">
            <Metric label="Reproducibility rate" value={data.reproducibilityRate} numerator={data.reproducedFindings} denominator={data.findingsRetested} />
            <Metric label="False positive rate" value={data.falsePositiveRate} numerator={data.confirmedFalsePositives} denominator={data.findingsReviewed} />
          </div>
          <div className="mt-6 flex items-start gap-2 rounded-lg border border-amber-500/20 bg-amber-500/5 p-3 text-xs text-amber-200">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
            Rates use unique findings with a recorded retest/review; N/A means no records exist yet.
          </div>
        </section>
      </div>
      <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
        <div className="flex items-center gap-2"><Activity className="h-5 w-5 text-cyan-400" /><h3 className="font-semibold text-white">Recent scans</h3></div>
        {recentScanChartData.length ? (
          <div className="recent-scans-chart mt-4 h-64 min-w-0">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart
                data={recentScanChartData}
                margin={{ top: 8, right: 8, bottom: 4, left: -16 }}
                barCategoryGap="28%"
              >
                <CartesianGrid stroke="var(--sentinel-chart-grid)" strokeOpacity={0.45} vertical={false} />
                <XAxis
                  dataKey="displayLabel"
                  stroke="var(--sentinel-chart-axis)"
                  tick={{ fill: 'var(--sentinel-chart-axis)', fontSize: 11 }}
                  tickLine={false}
                  axisLine={false}
                  interval="preserveStartEnd"
                  minTickGap={18}
                  tickMargin={8}
                />
                <YAxis
                  allowDecimals={false}
                  stroke="var(--sentinel-chart-axis)"
                  tick={{ fill: 'var(--sentinel-chart-axis)', fontSize: 11 }}
                  tickLine={false}
                  axisLine={false}
                  width={36}
                />
                <Tooltip
                  cursor={false}
                  offset={10}
                  allowEscapeViewBox={{ x: false, y: false }}
                  wrapperStyle={{ outline: 'none', pointerEvents: 'none', zIndex: 20 }}
                  content={({ active, payload }) => {
                    if (!active || !payload?.length) return null;
                    const scan = payload[0].payload as (typeof recentScanChartData)[number];
                    return <RecentScanTooltip scan={scan} />;
                  }}
                />
                <Bar
                  dataKey="findingCount"
                  name="Findings"
                  fill="var(--sentinel-chart-bar)"
                  activeBar={{ fill: 'var(--sentinel-chart-bar-hover)' }}
                  radius={[5, 5, 0, 0]}
                  maxBarSize={36}
                  isAnimationActive
                  animationDuration={350}
                  animationEasing="ease-out"
                />
              </BarChart>
            </ResponsiveContainer>
          </div>
        ) : (
          <div className="mt-4 flex h-64 items-center justify-center rounded-lg border border-dashed border-slate-700 bg-slate-950/30">
            <div className="text-center">
              <Activity className="mx-auto h-6 w-6 text-slate-500" />
              <p className="mt-2 text-sm font-medium text-slate-300">No recent scans yet</p>
              <p className="mt-1 text-xs text-slate-500">Completed scans will appear here.</p>
            </div>
          </div>
        )}
      </section>
      <section className="rounded-xl border border-violet-500/30 bg-gradient-to-br from-violet-950/20 via-slate-900/80 to-slate-900/90 p-5 shadow-lg">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-violet-500/20 pb-3">
          <div className="flex items-center gap-2.5">
            <div className="flex h-7 w-7 items-center justify-center rounded-lg bg-violet-600/20 text-violet-300 ring-1 ring-violet-500/30">
              <BrainCircuit className="h-4 w-4" />
            </div>
            <div>
              <h3 className="text-sm font-bold text-white tracking-wide">
                ML ADVISORY RISK PREDICTIONS
              </h3>
              <p className="text-[11px] text-slate-400">
                Decision Tree Classifier (sentinelai_model.pkl) · 17 HTTP Response Header Posture Indicators
              </p>
            </div>
          </div>
          <span className="inline-flex items-center gap-1 rounded bg-violet-500/10 px-2.5 py-1 text-[10px] font-semibold uppercase tracking-wider text-violet-300 ring-1 ring-violet-500/30">
            <Sparkles className="h-2.5 w-2.5" />
            Advisory Insights Only
          </span>
        </div>

        <div className="mt-4 grid gap-4 lg:grid-cols-12">
          {/* Latest Saved Prediction */}
          <div className="lg:col-span-6 rounded-lg bg-slate-950/80 p-4 border border-slate-800">
            <p className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              Latest Scan ML Advisory
            </p>
            {data.latestRiskPrediction ? (
              <div className="mt-3 space-y-2.5">
                <div className="flex items-center gap-3">
                  <span
                    className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1 text-sm font-bold uppercase tracking-wider ring-1 ${
                      data.latestRiskPrediction.predictedRisk === 'High Risk'
                        ? 'bg-rose-500/15 text-rose-300 ring-rose-500/40'
                        : data.latestRiskPrediction.predictedRisk === 'Medium Risk'
                        ? 'bg-amber-500/15 text-amber-300 ring-amber-500/40'
                        : 'bg-emerald-500/15 text-emerald-300 ring-emerald-500/40'
                    }`}
                  >
                    {data.latestRiskPrediction.predictedRisk === 'High Risk' ? (
                      <AlertTriangle className="h-4 w-4 text-rose-400" />
                    ) : data.latestRiskPrediction.predictedRisk === 'Medium Risk' ? (
                      <AlertTriangle className="h-4 w-4 text-amber-400" />
                    ) : (
                      <ShieldCheck className="h-4 w-4 text-emerald-400" />
                    )}
                    {data.latestRiskPrediction.predictedRisk}
                  </span>
                  <span className="text-xs text-slate-400">
                    {data.latestRiskPrediction.source === 'scanner' ? 'From response headers' : 'From manual input'}
                    {data.latestRiskPrediction.targetName ? ` · ${data.latestRiskPrediction.targetName}` : ''}
                    {data.latestRiskPrediction.isDemo ? ' · DEMO' : ''}
                  </span>
                </div>

                {/* Class Probabilities Bar if available */}
                {data.latestRiskPrediction.classProbabilities && (
                  <div className="space-y-1.5 pt-1">
                    {Object.entries(data.latestRiskPrediction.classProbabilities).map(([cls, prob]) => {
                      const pct = Math.round(Number(prob) * 100);
                      const barColor =
                        cls === 'High Risk' ? 'bg-rose-500' : cls === 'Medium Risk' ? 'bg-amber-500' : 'bg-emerald-500';
                      return (
                        <div key={cls} className="space-y-0.5 text-[11px]">
                          <div className="flex justify-between text-slate-400">
                            <span>{cls}</span>
                            <span className="font-mono">{pct}%</span>
                          </div>
                          <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
                            <div className={`h-full rounded-full ${barColor}`} style={{ width: `${pct}%` }} />
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}

                <p className="text-[11px] text-slate-500 pt-1">
                  Evaluated at: {new Date(data.latestRiskPrediction.createdAt).toLocaleString()}
                </p>
              </div>
            ) : (
              <p className="mt-3 text-sm text-slate-400">No scans with ML predictions recorded yet.</p>
            )}
          </div>

          {/* Distribution Counters */}
          <div className="lg:col-span-6 grid gap-2.5 sm:grid-cols-3">
            {[
              { label: 'Low Risk', color: 'text-emerald-400', border: 'border-emerald-500/20' },
              { label: 'Medium Risk', color: 'text-amber-400', border: 'border-amber-500/20' },
              { label: 'High Risk', color: 'text-rose-400', border: 'border-rose-500/20' },
            ].map(({ label, color, border }) => (
              <div key={label} className={`rounded-lg bg-slate-950/80 p-3.5 border ${border} flex flex-col justify-between`}>
                <p className="text-xs font-semibold uppercase tracking-wider text-slate-400">{label}</p>
                <p className={`mt-2 text-2xl font-bold font-mono ${color}`}>
                  {data.riskPredictionDistribution[label] || 0}
                </p>
                <p className="mt-1 text-[10px] text-slate-500">Recorded assessments</p>
              </div>
            ))}
          </div>
        </div>

        {/* Advisory Isolation Callout */}
        <p className="mt-3 rounded-lg border border-violet-500/20 bg-violet-950/20 px-3 py-2 text-[11px] text-violet-200">
          <strong>Advisory Separation:</strong> Machine learning risk classification is an advisory evaluation of HTTP response header posture; it is strictly separated from verified deterministic scanner findings and does not define vulnerability severities.
        </p>
      </section>
      <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
        <h3 className="font-semibold text-white">Baseline comparison</h3>
        <div className="mt-4 grid gap-4 sm:grid-cols-2">
          <div className="rounded-lg bg-slate-950 p-4"><p className="text-sm text-slate-400">{data.baseline.label}</p><p className="mt-2 text-2xl text-white">{data.baseline.scannerFindings} findings</p></div>
          <div className="rounded-lg bg-slate-950 p-4"><p className="text-sm text-slate-400">{data.proposed.label}</p><p className="mt-2 text-2xl text-white">{data.proposed.findingsWithRetest} retested / {data.proposed.reviewedFindings} reviewed</p></div>
        </div>
        <p className="mt-3 text-xs text-slate-500">{data.comparisonNote}</p>
      </section>
    </div>
  );
}

function RecentScanTooltip({ scan }: { scan: DashboardData['recentScans'][number] & { targetLabel: string; displayLabel: string } }) {
  const startedAt = new Date(scan.startedAt);
  const formattedDate = Number.isNaN(startedAt.getTime())
    ? null
    : new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' }).format(startedAt);
  const severities = [
    { label: 'Critical', value: scan.criticalCount, color: 'var(--sentinel-risk-critical)' },
    { label: 'High', value: scan.highCount, color: 'var(--sentinel-risk-high)' },
    { label: 'Medium', value: scan.mediumCount, color: 'var(--sentinel-risk-medium)' },
    { label: 'Low', value: scan.lowCount, color: 'var(--sentinel-risk-low)' },
  ].filter((item) => typeof item.value === 'number' && Number.isFinite(item.value));

  return (
    <div className="w-[212px] rounded-lg border border-slate-700 bg-sentinel-card p-3 text-slate-200 shadow-xl">
      <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">Recent Scan</p>
      {scan.targetLabel && <p className="mt-1 break-words text-sm font-semibold text-slate-100">{scan.targetLabel}</p>}
      {formattedDate && <p className="mt-0.5 text-[11px] text-slate-400">{formattedDate}</p>}
      <div className="mt-2 border-t border-slate-700 pt-2">
        {typeof scan.findingCount === 'number' && Number.isFinite(scan.findingCount) && (
          <div className="flex items-center justify-between text-xs font-semibold">
            <span>Total Findings</span><span>{scan.findingCount}</span>
          </div>
        )}
        {severities.length > 0 && (
          <div className="mt-1.5 grid grid-cols-2 gap-x-3 gap-y-1 text-[11px]">
            {severities.map(({ label, value, color }) => (
              <div key={label} className="flex justify-between gap-2">
                <span className="text-slate-400">{label}</span>
                <span className="font-semibold" style={{ color }}>{value}</span>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}

function isUuid(value: string) {
  return /^[\da-f]{8}-[\da-f]{4}-[\da-f]{4}-[\da-f]{4}-[\da-f]{12}$/i.test(value);
}

function getTargetDomain(targetUrl?: string | null) {
  return targetUrl?.trim().replace(/^https?:\/\//i, '').split(/[/?#]/, 1)[0].replace(/^www\./i, '') || '';
}

function truncateLabel(label: string, maxLength: number) {
  return label.length > maxLength ? `${label.slice(0, maxLength - 1)}…` : label;
}

function Metric({ label, value, numerator, denominator }: { label: string; value: number | null; numerator: number; denominator: number }) {
  return <div className="rounded-lg bg-slate-950 p-4"><p className="text-sm text-slate-400">{label}</p><p className="mt-2 text-2xl font-semibold text-white">{value === null ? 'N/A' : `${value}%`}</p><p className="mt-1 text-xs text-slate-500">{numerator} / {denominator}</p></div>;
}

export function PageHeading({ title, description }: { title: string; description: string }) {
  return <div><h2 className="text-2xl font-bold text-white">{title}</h2><p className="mt-1 text-sm text-slate-400">{description}</p></div>;
}

export function ErrorPanel({ message }: { message: string }) {
  return <div role="alert" className="rounded-xl border border-rose-500/30 bg-rose-500/10 p-4 text-sm text-rose-200">{message}</div>;
}
