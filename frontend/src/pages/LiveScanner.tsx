import { useEffect, useState } from 'react';
import {
  AlertTriangle,
  BrainCircuit,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Info,
  LoaderCircle,
  Play,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  XCircle
} from 'lucide-react';
import { Link, useSearchParams } from 'react-router-dom';
import { apiClient } from '../services/apiClient';
import { getApiErrorMessage } from '../services/apiErrors';
import { ErrorPanel, PageHeading } from './ApiDashboard';

interface Target {
  id: string;
  name: string;
  url: string;
  authorizationStatus: string;
  authorizationReference: string | null;
  isDemo: boolean;
  isArchived?: boolean;
}

interface Check {
  checkId?: string;
  check_id?: string;
  name: string;
  category: string;
  status: string;
  severity: string;
  description: string;
  evidence: string;
  remediation: string;
}

interface MLAdvisoryData {
  advisory_risk_level?: string;
  advisoryRiskLevel?: string;
  class_probabilities?: Record<string, number>;
  classProbabilities?: Record<string, number>;
  features?: Record<string, number>;
  feature_columns?: string[];
  features_present_count?: number;
  features_missing_count?: number;
  model_name?: string;
  is_advisory?: boolean;
  note?: string;
}

interface Scan {
  id: string;
  targetId: string;
  status: string;
  startedAt: string;
  httpStatus: number | null;
  durationMs: number;
  finalUrl: string;
  checks: Check[];
  label: string;
  isDemo: boolean;
  riskPredictionStatus?: string;
  riskPrediction?: { predictedRisk: string; note: string; predictionId?: string } | null;
  advisoryRiskPrediction?: MLAdvisoryData | null;
  advisory_risk_prediction?: MLAdvisoryData | null;
}

export function LiveScanner() {
  const [searchParams] = useSearchParams();
  const requestedTargetId = searchParams.get('targetId');
  const [targets, setTargets] = useState<Target[]>([]);
  const [targetId, setTargetId] = useState('');
  const [scan, setScan] = useState<Scan | null>(null);
  const [history, setHistory] = useState<Scan[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [showFeatureDetails, setShowFeatureDetails] = useState(false);

  const selectedTarget = targets.find((item) => item.id === targetId);
  const selectedTargetIsDemo = selectedTarget?.isDemo ?? false;

  useEffect(() => {
    Promise.all([
      apiClient.get<Target[]>('/api/targets'),
      apiClient.get<Scan[]>('/api/scans'),
    ])
      .then(([targetResponse, scanResponse]) => {
        const activeTargetsOnly = targetResponse.data.filter((item) => !item.isArchived);
        setTargets(activeTargetsOnly);
        const requestedTarget = activeTargetsOnly.find((item) => item.id === requestedTargetId);
        const validRequested = requestedTarget && (requestedTarget.isDemo || requestedTarget.authorizationStatus === 'authorized')
          ? requestedTarget.id
          : '';
        const fallbackTarget =
          activeTargetsOnly.find(
            (item) => item.authorizationStatus === 'authorized' && item.authorizationReference
          )?.id || activeTargetsOnly.find((item) => item.isDemo)?.id || '';
        setTargetId(validRequested || fallbackTarget || '');
        setHistory(scanResponse.data);
      })
      .catch((cause: unknown) => setError(getApiErrorMessage(cause)));
  }, [requestedTargetId]);

  const runScan = async () => {
    if (!targetId) return;
    setBusy(true);
    setError('');
    setScan(null);
    try {
      const response = await apiClient.post<Scan>('/api/scans/start', { targetId });
      setScan(response.data);
      setHistory((previous) => [response.data, ...previous]);
    } catch (cause) {
      setError(getApiErrorMessage(cause));
    } finally {
      setBusy(false);
    }
  };

  const eligibleLiveTargets = targets.filter(
    (item) => !item.isDemo && item.authorizationStatus === 'authorized' && item.authorizationReference
  );

  // Filter out targets with 'pending' status unless they are SIMULATED DEMO targets
  const eligibleDropdownTargets = targets.filter(
    (item) => item.isDemo || item.authorizationStatus === 'authorized'
  );

  const selectedTargetIsEligible = Boolean(
    selectedTarget &&
      (selectedTarget.isDemo ||
        (selectedTarget.authorizationStatus === 'authorized' && selectedTarget.authorizationReference))
  );

  // Extract ML advisory prediction from scan response (handles camelCase or snake_case)
  const advisoryData = scan?.advisoryRiskPrediction || scan?.advisory_risk_prediction;
  const predictedLevel =
    advisoryData?.advisory_risk_level ||
    advisoryData?.advisoryRiskLevel ||
    null;
  const classProbs =
    advisoryData?.class_probabilities ||
    advisoryData?.classProbabilities ||
    null;
  const featureMap = advisoryData?.features || null;

  return (
    <div className="space-y-6">
      <PageHeading
        title="Passive Security Scanner"
        description="Live targets receive one safe passive HEAD request to the exact approved URL. Response headers are analyzed by deterministic security checks and fed to the SentinelAI ML Decision Tree model for advisory risk assessment."
      />

      {/* Target Selector and Trigger */}
      <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
        <label className="block text-xs text-slate-400">
          Target
          <select
            value={targetId}
            onChange={(event) => setTargetId(event.target.value)}
            className="mt-2 w-full rounded-lg border border-slate-700 bg-slate-950 p-3 text-sm text-white md:max-w-xl"
          >
            <option value="">Select a target</option>
            {eligibleDropdownTargets.map((item) => {
              const statusLabel = item.isDemo
                ? (item.authorizationStatus === 'pending' ? 'simulated' : item.authorizationStatus)
                : item.authorizationStatus;
              return (
                <option
                  key={item.id}
                  value={item.id}
                  disabled={!item.isDemo && (item.authorizationStatus !== 'authorized' || !item.authorizationReference)}
                >
                  {item.isDemo ? '[SIMULATED DEMO · no network] ' : ''}
                  {item.name} — {statusLabel}
                </option>
              );
            })}
          </select>
        </label>
        <button
          onClick={runScan}
          disabled={busy || !selectedTargetIsEligible}
          className="mt-4 inline-flex items-center gap-2 rounded-lg bg-blue-600 px-4 py-2.5 text-sm font-medium text-white hover:bg-blue-500 disabled:opacity-50 transition-colors"
        >
          {busy ? <LoaderCircle className="h-4 w-4 animate-spin" /> : <Play className="h-4 w-4" />}
          {busy
            ? selectedTargetIsDemo
              ? 'Running simulated checks…'
              : 'Checking approved URL & evaluating ML risk…'
            : selectedTargetIsDemo
            ? 'Run simulated checks'
            : 'Run safe checks'}
        </button>
        {busy && (
          <p role="status" className="mt-3 text-xs text-slate-400">
            Executing safe passive inspection and SentinelAI Decision Tree advisory evaluation...
          </p>
        )}
        {!eligibleLiveTargets.length && (
          <p className="mt-3 text-sm text-amber-200">
            No live target is authorized for network checks. Select a demo target to run simulated checks without
            network access, or ask an administrator to record permission for a live target.{' '}
            <Link className="underline" to="/targets">
              Open Targets
            </Link>
            .
          </p>
        )}
      </section>

      {error && <ErrorPanel message={error} />}

      {/* Active Scan Results View */}
      {scan && (
        <section className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          {/* Header Info */}
          <div className="flex flex-wrap justify-between gap-2 border-b border-slate-800 pb-4">
            <div>
              <div className="flex items-center gap-2">
                <h3 className="font-semibold text-white">
                  {scan.isDemo ? 'Simulated demo scan results' : 'Observed scan results'}
                </h3>
                {scan.isDemo && (
                  <span className="rounded bg-amber-500/10 px-2 py-0.5 text-[10px] font-semibold text-amber-300">
                    SIMULATED
                  </span>
                )}
              </div>
              <p className="mt-1 break-all font-mono text-xs text-slate-400">
                {scan.isDemo ? `Sample target: ${scan.finalUrl}` : scan.finalUrl}
              </p>
            </div>
            <div className="text-right text-xs text-slate-400">
              <span
                className={`rounded-full px-2.5 py-1 font-medium ${
                  scan.status === 'completed'
                    ? 'bg-emerald-500/10 text-emerald-300'
                    : 'bg-amber-500/10 text-amber-200'
                }`}
              >
                {scan.status}
              </span>
              <p className="mt-2 font-mono">
                {scan.isDemo ? 'No network request' : `HTTP ${scan.httpStatus ?? '—'} · ${scan.durationMs} ms`}
              </p>
              <p className="text-[11px] text-slate-500">{new Date(scan.startedAt).toLocaleString()}</p>
            </div>
          </div>

          {/* ========================================================================= */}
          {/* ML ADVISORY RISK PREDICTION (KEPT STRICTLY SEPARATE FROM SCANNER FINDINGS) */}
          {/* ========================================================================= */}
          <div className="rounded-xl border border-violet-500/30 bg-gradient-to-br from-violet-950/40 via-slate-950/80 to-slate-900/90 p-5 shadow-lg backdrop-blur">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-violet-500/20 pb-3">
              <div className="flex items-center gap-2.5">
                <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-violet-600/20 text-violet-300 ring-1 ring-violet-500/40">
                  <BrainCircuit className="h-4 w-4" />
                </div>
                <div>
                  <div className="flex items-center gap-2">
                    <h4 className="text-sm font-bold text-white tracking-wide">
                      ML ADVISORY RISK PREDICTION
                    </h4>
                    <span className="inline-flex items-center gap-1 rounded bg-violet-500/10 px-2 py-0.5 text-[10px] font-semibold tracking-wider uppercase text-violet-300 ring-1 ring-violet-500/30">
                      <Sparkles className="h-2.5 w-2.5" />
                      Decision Tree (sentinelai_model.pkl)
                    </span>
                  </div>
                  <p className="text-[11px] text-slate-400">
                    Evaluates 17 HTTP response header posture indicators via Scikit-learn
                  </p>
                </div>
              </div>

              {/* Advisory Risk Badge */}
              {predictedLevel ? (
                <div
                  className={`inline-flex items-center gap-2 rounded-lg px-3.5 py-1.5 text-xs font-bold uppercase tracking-wider shadow-sm ring-1 ${
                    predictedLevel === 'High Risk'
                      ? 'bg-rose-500/15 text-rose-300 ring-rose-500/40'
                      : predictedLevel === 'Medium Risk'
                      ? 'bg-amber-500/15 text-amber-300 ring-amber-500/40'
                      : 'bg-emerald-500/15 text-emerald-300 ring-emerald-500/40'
                  }`}
                >
                  {predictedLevel === 'High Risk' ? (
                    <AlertTriangle className="h-4 w-4 text-rose-400" />
                  ) : predictedLevel === 'Medium Risk' ? (
                    <AlertTriangle className="h-4 w-4 text-amber-400" />
                  ) : (
                    <ShieldCheck className="h-4 w-4 text-emerald-400" />
                  )}
                  <span>{predictedLevel}</span>
                </div>
              ) : (
                <span className="text-xs text-slate-500">Prediction not generated</span>
              )}
            </div>

            {/* Prediction Body */}
            <div className="mt-4 grid gap-4 lg:grid-cols-12">
              {/* Left Column: Probabilities & Explanations */}
              <div className="lg:col-span-7 space-y-3">
                <p className="text-xs text-slate-300 leading-relaxed">
                  {advisoryData?.note ||
                    'Machine learning advisory risk assessment derived from observed HTTP response header posture.'}
                </p>

                {/* Class Probabilities Bars */}
                {classProbs && (
                  <div className="rounded-lg bg-slate-950/70 p-3.5 border border-slate-800/80">
                    <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400 mb-2.5">
                      Class Probabilities
                    </p>
                    <div className="space-y-2">
                      {['High Risk', 'Medium Risk', 'Low Risk'].map((cls) => {
                        const prob = classProbs[cls] ?? 0;
                        const pct = Math.round(prob * 100);
                        const barColor =
                          cls === 'High Risk'
                            ? 'bg-rose-500'
                            : cls === 'Medium Risk'
                            ? 'bg-amber-500'
                            : 'bg-emerald-500';
                        return (
                          <div key={cls} className="space-y-1">
                            <div className="flex justify-between text-xs">
                              <span className="text-slate-300 font-medium">{cls}</span>
                              <span className="font-mono text-slate-400">{pct}% ({prob.toFixed(2)})</span>
                            </div>
                            <div className="h-2 w-full overflow-hidden rounded-full bg-slate-800">
                              <div
                                className={`h-full rounded-full transition-all duration-500 ${barColor}`}
                                style={{ width: `${pct}%` }}
                              />
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  </div>
                )}
              </div>

              {/* Right Column: 17 Header Posture Indicators */}
              <div className="lg:col-span-5 rounded-lg bg-slate-950/70 p-3.5 border border-slate-800/80 flex flex-col justify-between">
                <div>
                  <div className="flex items-center justify-between">
                    <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                      Header Indicators (17 Features)
                    </p>
                    {featureMap && (
                      <span className="text-xs font-mono text-cyan-300 font-semibold">
                        {Object.values(featureMap).filter((v) => v === 1).length}/17 Active
                      </span>
                    )}
                  </div>
                  <p className="mt-1 text-[11px] text-slate-500">
                    Binary posture conversion: 1 (present & not 'Missing') vs 0 (missing).
                  </p>
                </div>

                {featureMap && (
                  <div className="mt-3">
                    <button
                      type="button"
                      onClick={() => setShowFeatureDetails(!showFeatureDetails)}
                      className="inline-flex items-center gap-1.5 text-xs text-violet-300 hover:text-violet-200 transition-colors"
                    >
                      {showFeatureDetails ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
                      {showFeatureDetails ? 'Collapse 17 Features' : 'Inspect 17 Header Features'}
                    </button>
                    {showFeatureDetails && (
                      <div className="mt-2.5 max-h-48 overflow-y-auto space-y-1 pr-1 text-[11px] font-mono">
                        {Object.entries(featureMap).map(([key, val]) => (
                          <div
                            key={key}
                            className={`flex items-center justify-between rounded px-2 py-1 ${
                              val === 1
                                ? 'bg-emerald-950/30 text-emerald-300 border border-emerald-900/30'
                                : 'bg-slate-900/60 text-slate-500'
                            }`}
                          >
                            <span className="truncate">{key}</span>
                            <span className="font-bold shrink-0 ml-2">
                              {val === 1 ? '1 [PRESENT]' : '0 [MISSING]'}
                            </span>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                )}
              </div>
            </div>

            {/* Explicit Architectural Isolation Callout */}
            <div className="mt-4 flex items-start gap-2.5 rounded-lg border border-violet-500/20 bg-violet-950/30 px-3 py-2 text-[11px] text-violet-200/90 leading-relaxed">
              <Info className="h-4 w-4 shrink-0 text-violet-400 mt-0.5" />
              <span>
                <strong>Architectural Isolation Notice:</strong> This configuration risk prediction is an automated
                advisory insight produced by a Scikit-learn Decision Tree model evaluating HTTP response header posture.
                It is maintained strictly distinct from the verified deterministic findings below and does not alter
                test case reproducibility or compliance audit ratings.
              </span>
            </div>
          </div>

          {/* ========================================================================= */}
          {/* VERIFIED SCANNER FINDINGS & CHECKS                                        */}
          {/* ========================================================================= */}
          <div>
            <div className="flex items-center justify-between mb-3">
              <h4 className="text-sm font-semibold text-white uppercase tracking-wider">
                Deterministic Scanner Checks ({scan.checks.length})
              </h4>
              <span className="text-xs text-slate-400">
                {scan.checks.filter((c) => c.status === 'PASS').length} Passed ·{' '}
                {scan.checks.filter((c) => c.status === 'FAIL').length} Failed ·{' '}
                {scan.checks.filter((c) => c.status === 'WARNING').length} Warnings
              </span>
            </div>

            <div className="space-y-3">
              {scan.checks.map((check) => (
                <article
                  key={check.checkId || check.check_id}
                  className="rounded-lg border border-slate-800 bg-slate-950/70 p-4 transition-colors hover:border-slate-700"
                >
                  <div className="flex flex-wrap justify-between gap-2">
                    <div className="flex items-center gap-2">
                      {check.status === 'PASS' ? (
                        <CheckCircle2 className="h-4 w-4 text-emerald-400 shrink-0" />
                      ) : check.status === 'FAIL' ? (
                        <XCircle className="h-4 w-4 text-rose-400 shrink-0" />
                      ) : (
                        <AlertTriangle className="h-4 w-4 text-amber-400 shrink-0" />
                      )}
                      <h5 className="font-medium text-white text-sm">{check.name}</h5>
                    </div>
                    <span
                      className={`text-xs font-semibold px-2 py-0.5 rounded ${
                        check.status === 'PASS'
                          ? 'bg-emerald-500/10 text-emerald-300'
                          : check.status === 'FAIL'
                          ? 'bg-rose-500/10 text-rose-300'
                          : 'bg-amber-500/10 text-amber-200'
                      }`}
                    >
                      {check.status} · {check.severity}
                    </span>
                  </div>
                  <p className="mt-2 text-xs text-slate-300">{check.description}</p>
                  <p className="mt-2 break-words font-mono text-[11px] text-slate-400 bg-slate-900/60 rounded p-2">
                    Evidence: {check.evidence}
                  </p>
                  {check.status === 'FAIL' || check.status === 'WARNING' ? (
                    <p className="mt-2 text-xs text-cyan-200">Remediation: {check.remediation}</p>
                  ) : null}
                </article>
              ))}
            </div>
          </div>
        </section>
      )}

      {/* Historical Scans */}
      <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
        <h3 className="font-semibold text-white">Scan history</h3>
        <p className="text-xs text-slate-400 mt-1 mb-3">
          Select any past assessment to inspect its deterministic findings and ML advisory prediction.
        </p>
        <div className="space-y-2">
          {history.map((item) => {
            const findingCount = item.checks.filter(
              (check) => check.status === 'FAIL' || check.status === 'WARNING'
            ).length;
            const itemAdvisory =
              item.advisoryRiskPrediction?.advisory_risk_level ||
              item.advisory_risk_prediction?.advisory_risk_level;
            const isSelected = scan?.id === item.id;

            return (
              <article
                key={item.id}
                onClick={() => setScan(item)}
                className={`cursor-pointer rounded-lg p-3 text-xs transition-colors border ${
                  isSelected
                    ? 'border-blue-500 bg-blue-950/20'
                    : 'border-slate-800/80 bg-slate-950 hover:border-slate-700'
                }`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <strong className="text-slate-200 font-medium">
                      {item.isDemo
                        ? `SIMULATED DEMO SCAN · ${item.status}`
                        : `Observed scan · ${item.status} · HTTP ${item.httpStatus ?? '—'}`}
                    </strong>
                    {itemAdvisory && (
                      <span className="rounded bg-violet-500/10 px-2 py-0.5 text-[10px] font-semibold text-violet-300 ring-1 ring-violet-500/20">
                        ML Advisory: {itemAdvisory}
                      </span>
                    )}
                  </div>
                  <span className="text-slate-500">{new Date(item.startedAt).toLocaleString()}</span>
                </div>
                <p className="mt-1 break-all font-mono text-[11px] text-slate-400">{item.finalUrl}</p>
                <p className="mt-1 text-slate-300">
                  {findingCount} warning/fail check(s) · {item.isDemo ? 'illustrative sample data' : `${item.durationMs} ms`}
                </p>
              </article>
            );
          })}
          {!history.length && <p className="text-sm text-slate-400">No scans are recorded yet.</p>}
        </div>
      </section>

      {/* Safety Notice */}
      <div className="flex items-start gap-2 rounded-lg border border-amber-500/20 bg-amber-500/5 p-3 text-xs text-amber-100">
        <ShieldAlert className="h-4 w-4 shrink-0 mt-0.5" />
        <span>
          External targets are checked only after an administrator records an authorization reference. Private and
          reserved network destinations are blocked; localhost lab targets are supported.
        </span>
      </div>
    </div>
  );
}
