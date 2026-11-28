import { useEffect, useState } from 'react';
import { Download, FileCode, FileSpreadsheet, FileText, History, ShieldCheck } from 'lucide-react';
import { apiClient } from '../services/apiClient';
import { downloadApiFile, getApiErrorMessage } from '../services/apiErrors';
import { ErrorPanel, PageHeading } from './ApiDashboard';

interface Target {
  id: string;
  name: string;
  isDemo: boolean;
  authorizationStatus: string;
}

interface Summary {
  target: { id: string; name: string; url: string; scope: string; isDemo: boolean };
  latestScanAt: string | null;
  scanCount: number;
  findings: Array<{ id: string; name: string; severity: string; status: string; testCaseId: string | null }>;
  severityCounts: Record<string, number>;
  reproducibility: { numerator: number; denominator: number; rate: number | null };
  falsePositives: { numerator: number; denominator: number; rate: number | null };
  testRuns: number;
  limitations: string;
}

interface PersistedReport {
  id: string;
  targetId: string;
  targetName: string;
  reportType: string;
  generatedAt: string;
  summary: string;
  isDemo: boolean;
  findingCount: number;
}

export function ReportCenter() {
  const [targets, setTargets] = useState<Target[]>([]);
  const [targetId, setTargetId] = useState('');
  const [summary, setSummary] = useState<Summary | null>(null);
  const [persistedReports, setPersistedReports] = useState<PersistedReport[]>([]);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const loadReportsHistory = () => {
    apiClient.get<PersistedReport[]>('/api/reports/history')
      .then((res) => setPersistedReports(res.data))
      .catch((cause: unknown) => setError(getApiErrorMessage(cause)));
  };

  useEffect(() => {
    apiClient.get<Target[]>('/api/targets')
      .then((targetResponse) => {
        setTargets(targetResponse.data);
        const defaultTarget = targetResponse.data.find(
          (item) => !item.isDemo && item.authorizationStatus === 'authorized',
        ) || targetResponse.data.find((item) => item.isDemo) || targetResponse.data[0];
        setTargetId(defaultTarget?.id || '');
      })
      .catch((cause: unknown) => setError(getApiErrorMessage(cause)));

    loadReportsHistory();
  }, []);

  useEffect(() => {
    if (targetId) {
      apiClient.get<Summary>(`/api/reports/${targetId}/summary`)
        .then((response) => setSummary(response.data))
        .catch((cause: unknown) => setError(getApiErrorMessage(cause)));
    }
  }, [targetId]);

  const downloadReport = async (format: 'pdf' | 'csv') => {
    if (!targetId) return;
    setBusy(true);
    setError('');
    try {
      await downloadApiFile(
        `/api/reports/${targetId}/${format === 'pdf' ? 'pdf' : 'findings.csv'}`,
        `sentinelai-${targetId}-assessment.${format}`
      );
    } catch (cause) {
      setError(getApiErrorMessage(cause));
    } finally {
      setBusy(false);
    }
  };

  const downloadTestSuite = async (format: 'json' | 'csv') => {
    if (!targetId) return;
    setBusy(true);
    setError('');
    try {
      await downloadApiFile(
        `/api/reports/${targetId}/test-suite.${format}`,
        `sentinelai-${targetId}-test-suite.${format}`
      );
    } catch (cause) {
      setError(getApiErrorMessage(cause));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <PageHeading
        title="Assessment Reports"
        description="Compile formal deliverables, reproducible test suites, and downloadable PDF/CSV audit reports."
      />

      {error && <ErrorPanel message={error} />}

      <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
        <label className="block text-xs font-semibold text-slate-300 uppercase tracking-wider">
          Assessment Target Application *
          <select
            value={targetId}
            onChange={(event) => setTargetId(event.target.value)}
            className="mt-2 w-full rounded-lg border border-slate-700 bg-slate-950 p-3 text-sm text-white md:max-w-xl focus:border-cyan-500 focus:outline-none"
          >
            <option value="">Select target</option>
            {targets.map((item) => (
              <option key={item.id} value={item.id}>
                {item.isDemo ? '[SIMULATED DEMO] ' : ''}{item.name} ({item.authorizationStatus})
              </option>
            ))}
          </select>
        </label>

        {summary && (
          <>
            <div className="mt-5 border-t border-slate-800/80 pt-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="font-semibold text-white">
                  {summary.target.name}
                  {summary.target.isDemo && (
                    <span className="ml-2 rounded bg-violet-500/10 px-2 py-0.5 text-xs font-semibold text-violet-300">
                      SIMULATED DEMO REPORT
                    </span>
                  )}
                </h3>
                <span className="font-mono text-xs text-slate-400">
                  {summary.target.url}
                </span>
              </div>
              <p className="mt-1 text-xs text-slate-400">
                Scope: {summary.target.scope} · Last scan: {summary.latestScanAt ? new Date(summary.latestScanAt).toLocaleString() : 'none'} · {summary.scanCount} scans
              </p>
            </div>

            {/* Severity Distribution */}
            <div className="mt-4">
              <span className="text-xs font-semibold text-slate-400 uppercase tracking-wider block mb-2">
                Discovered Findings by Severity
              </span>
              <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-5">
                {Object.entries(summary.severityCounts).map(([severity, count]) => (
                  <div key={severity} className="rounded-lg bg-slate-950 p-3 text-sm border border-slate-800/80">
                    <span className="capitalize text-slate-400">{severity}</span>
                    <strong className="float-right text-white font-bold">{count}</strong>
                  </div>
                ))}
              </div>
            </div>

            {/* Quality Metrics */}
            <div className="mt-4 rounded-lg bg-slate-950/80 p-3.5 border border-slate-800 text-xs text-slate-300 flex flex-wrap items-center justify-between gap-3">
              <div>
                <span className="text-slate-400">Reproducibility Rate: </span>
                <strong className="text-emerald-300 font-bold">
                  {summary.reproducibility.rate === null ? 'N/A' : `${summary.reproducibility.rate}%`}
                </strong>
                <span className="text-slate-500 ml-1">
                  ({summary.reproducibility.numerator} reproduced of {summary.reproducibility.denominator} retested)
                </span>
              </div>
              <div>
                <span className="text-slate-400">False Positive Rate: </span>
                <strong className="text-cyan-300 font-bold">
                  {summary.falsePositives.rate === null ? 'N/A' : `${summary.falsePositives.rate}%`}
                </strong>
                <span className="text-slate-500 ml-1">
                  ({summary.falsePositives.numerator} of {summary.falsePositives.denominator} reviewed)
                </span>
              </div>
              <div>
                <span className="text-slate-400">Executed Test Runs: </span>
                <strong className="text-white font-bold">{summary.testRuns}</strong>
              </div>
            </div>

            {/* Action Buttons */}
            <div className="mt-5 flex flex-wrap items-center gap-3">
              <button
                disabled={busy || !targetId}
                onClick={() => downloadReport('pdf')}
                className="inline-flex items-center gap-2 rounded-lg bg-blue-600 px-4 py-2 text-sm font-semibold text-white shadow-glow-sm hover:bg-blue-500 disabled:opacity-50"
              >
                <FileText className="h-4 w-4" />
                Download Formal PDF Report
              </button>
              <button
                disabled={busy || !targetId}
                onClick={() => downloadReport('csv')}
                className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-800/80 px-4 py-2 text-sm font-semibold text-white hover:bg-slate-700 disabled:opacity-50"
              >
                <Download className="h-4 w-4 text-emerald-400" />
                Export Findings (CSV)
              </button>
              <button
                disabled={busy || !targetId}
                onClick={() => downloadTestSuite('json')}
                className="inline-flex items-center gap-2 rounded-lg border border-cyan-500/30 bg-cyan-950/20 px-4 py-2 text-sm font-semibold text-cyan-200 hover:bg-cyan-900/30 disabled:opacity-50"
                title="Download executable test cases with expected vs observed evidence in JSON format"
              >
                <FileCode className="h-4 w-4 text-cyan-400" />
                Reproducible Test Suite (JSON)
              </button>
              <button
                disabled={busy || !targetId}
                onClick={() => downloadTestSuite('csv')}
                className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-800/80 px-4 py-2 text-sm font-semibold text-slate-200 hover:bg-slate-700 disabled:opacity-50"
                title="Download executable test cases in CSV spreadsheet format"
              >
                <FileSpreadsheet className="h-4 w-4 text-teal-400" />
                Reproducible Test Suite (CSV)
              </button>
            </div>

            <p className="mt-3 text-xs text-amber-200/90">{summary.limitations}</p>
          </>
        )}
      </section>

      {/* Target Findings Preview */}
      {summary && summary.findings.length > 0 && (
        <section className="space-y-3">
          <h3 className="text-sm font-semibold text-slate-300 uppercase tracking-wider">
            Findings Catalog Preview ({summary.findings.length})
          </h3>
          <div className="space-y-2">
            {summary.findings.map((item) => (
              <article key={item.id} className="rounded-lg border border-slate-800 bg-slate-900/70 p-4 text-sm text-slate-300">
                <div className="flex items-center justify-between gap-2">
                  <strong className="text-white">{item.name}</strong>
                  <span className="rounded px-2 py-0.5 text-xs font-semibold capitalize bg-amber-500/10 text-amber-300 border border-amber-500/20">
                    {item.severity}
                  </span>
                </div>
                <p className="mt-1 text-xs text-slate-500">
                  Status: <span className="text-slate-300 capitalize">{item.status}</span> · Test Case: {item.testCaseId || '—'}
                </p>
              </article>
            ))}
          </div>
        </section>
      )}

      {/* Persisted Assessment Reports History */}
      <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-4">
        <div className="flex items-center gap-2">
          <History className="h-5 w-5 text-cyan-400" />
          <h3 className="font-semibold text-white">Persisted Assessment Reports</h3>
        </div>
        <p className="text-xs text-slate-400">
          Historical assessment deliverables saved in the database. Download archived reports or reproducible test suites directly.
        </p>

        {persistedReports.length > 0 ? (
          <div className="space-y-3">
            {persistedReports.map((report) => (
              <div
                key={report.id}
                className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 rounded-lg border border-slate-800 bg-slate-950 p-4 text-xs"
              >
                <div>
                  <div className="flex items-center gap-2">
                    <span className="font-semibold text-white text-sm">{report.targetName}</span>
                    <span className="rounded bg-blue-500/10 px-2 py-0.5 text-[10px] font-semibold text-blue-300 border border-blue-500/20">
                      {report.reportType}
                    </span>
                    {report.isDemo && (
                      <span className="rounded bg-violet-500/10 px-2 py-0.5 text-[10px] font-semibold text-violet-300">
                        SIMULATED
                      </span>
                    )}
                  </div>
                  <p className="mt-1 text-slate-400">{report.summary}</p>
                  <p className="mt-1 text-[11px] text-slate-500 font-mono">
                    Generated: {new Date(report.generatedAt).toLocaleString()} · Findings: {report.findingCount}
                  </p>
                </div>

                <div className="flex items-center gap-2 shrink-0">
                  <button
                    type="button"
                    onClick={() => downloadApiFile(`/api/reports/${report.targetId}/pdf`, `sentinelai-${report.targetId}-report.pdf`)}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-blue-600/20 px-3 py-1.5 font-semibold text-blue-300 border border-blue-500/30 hover:bg-blue-600 hover:text-white transition-all"
                  >
                    <FileText className="h-3.5 w-3.5" />
                    PDF
                  </button>
                  <button
                    type="button"
                    onClick={() => downloadApiFile(`/api/reports/${report.targetId}/findings.csv`, `sentinelai-${report.targetId}-findings.csv`)}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-slate-800 px-3 py-1.5 font-semibold text-slate-300 border border-slate-700 hover:text-white hover:bg-slate-700 transition-all"
                  >
                    <Download className="h-3.5 w-3.5 text-emerald-400" />
                    CSV
                  </button>
                  <button
                    type="button"
                    onClick={() => downloadApiFile(`/api/reports/${report.targetId}/test-suite.json`, `sentinelai-${report.targetId}-test-suite.json`)}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-950/30 px-3 py-1.5 font-semibold text-cyan-300 border border-cyan-800/40 hover:bg-cyan-900/40 transition-all"
                  >
                    <FileCode className="h-3.5 w-3.5" />
                    JSON Suite
                  </button>
                </div>
              </div>
            ))}
          </div>
        ) : (
          <div className="rounded-lg border border-dashed border-slate-800 p-6 text-center text-xs text-slate-500">
            <ShieldCheck className="mx-auto mb-2 h-6 w-6 text-slate-600" />
            No archived reports recorded yet. Perform an assessment to generate your first deliverable.
          </div>
        )}
      </section>
    </div>
  );
}
