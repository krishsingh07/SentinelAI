import { useEffect, useMemo, useState } from 'react';
import { AlertCircle, LoaderCircle, Play, RotateCcw } from 'lucide-react';
import { Link, useLocation } from 'react-router-dom';
import { apiClient, anonymousApiClient } from '../services/apiClient';
import { getApiErrorMessage } from '../services/apiErrors';
import { ErrorPanel, PageHeading } from './ApiDashboard';

interface Target {
  id: string;
  name: string;
  url: string;
  authorizationStatus: string;
  authorizationReference: string | null;
  isDemo: boolean;
}

interface TestCase {
  id: string;
  name: string;
  objective: string;
  steps: string[];
  expectedResult: string;
}

type ExecutionStatus = 'pending' | 'passed' | 'failed' | 'error' | 'needs_review';

interface Result {
  id: string;
  testCaseId: string;
  targetId: string | null;
  status: ExecutionStatus;
  actualResult: string;
  evidence: string;
  executedAt: string;
  isDemo: boolean;
}

const requiresTarget = (testCase: TestCase) => !testCase.id.startsWith('RBAC-');

function isValidScannerUrl(value: string): boolean {
  try {
    const url = new URL(value);
    return ['http:', 'https:'].includes(url.protocol)
      && Boolean(url.hostname)
      && !url.username
      && !url.password
      && !url.search
      && !url.hash;
  } catch {
    return false;
  }
}

function isSelectableTarget(target: Target): boolean {
  if ((target as any).isArchived) return false;
  if (target.isDemo) return true;
  return target.authorizationStatus === 'authorized'
    && Boolean(target.authorizationReference?.trim())
    && isValidScannerUrl(target.url);
}

function targetLabel(target: Target): string {
  let hostname = target.url;
  try {
    hostname = new URL(target.url).hostname;
  } catch {
    // Keep the registered URL visible for malformed legacy records.
  }
  const status = target.isDemo
    ? (target.authorizationStatus === 'pending' ? 'simulated' : target.authorizationStatus)
    : target.authorizationStatus;
  const prefix = target.isDemo ? '[SIMULATED DEMO] ' : '';
  return `${prefix}${target.name} · ${hostname} — ${status}`;
}

function displayStatus(status: ExecutionStatus): string {
  return status === 'needs_review'
    ? 'Needs Review'
    : status.charAt(0).toUpperCase() + status.slice(1);
}

function statusClasses(status: ExecutionStatus): string {
  switch (status) {
    case 'passed': return 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300';
    case 'failed': return 'border-rose-500/30 bg-rose-500/10 text-rose-300';
    case 'error': return 'border-amber-500/30 bg-amber-500/10 text-amber-300';
    case 'needs_review': return 'border-violet-500/30 bg-violet-500/10 text-violet-300';
    default: return 'border-slate-600 bg-slate-800 text-slate-300';
  }
}

async function loadHistory(testCases: TestCase[], selectedTarget: string): Promise<Result[]> {
  const responses = await Promise.all(testCases.map((testCase) => {
    const targetId = requiresTarget(testCase) ? selectedTarget : '';
    return apiClient.get<Result[]>(`/api/test-cases/${testCase.id}/history`, {
      params: targetId ? { target_id: targetId } : undefined,
    });
  }));
  return responses
    .flatMap((response) => response.data)
    .sort((left, right) => Date.parse(right.executedAt) - Date.parse(left.executedAt));
}

export function TestCasesManager() {
  const location = useLocation();
  const [cases, setCases] = useState<TestCase[]>([]);
  const [targets, setTargets] = useState<Target[]>([]);
  const [selectedTarget, setSelectedTarget] = useState('');
  const [results, setResults] = useState<Result[]>([]);
  const [loadedKey, setLoadedKey] = useState('');
  const [loadedHistoryKey, setLoadedHistoryKey] = useState('');
  const [busyCase, setBusyCase] = useState('');
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  const loading = loadedKey !== location.key;
  const historyKey = `${location.key}:${selectedTarget}:${cases.map((testCase) => testCase.id).join(',')}`;
  const historyBusy = !loading && cases.length > 0 && loadedHistoryKey !== historyKey;
  const visibleResults = loadedHistoryKey === historyKey ? results : [];
  const selectableTargets = useMemo(() => targets.filter(isSelectableTarget), [targets]);
  const authorizedTargets = useMemo(() => selectableTargets.filter((t) => !t.isDemo), [selectableTargets]);
  const demoTargets = useMemo(() => selectableTargets.filter((t) => t.isDemo), [selectableTargets]);
  const selected = selectableTargets.find((target) => target.id === selectedTarget);

  useEffect(() => {
    let active = true;
    Promise.all([
      apiClient.get<TestCase[]>('/api/test-cases'),
      apiClient.get<Target[]>('/api/targets'),
    ])
      .then(([testCaseResponse, targetResponse]) => {
        if (!active) return;
        const available = targetResponse.data.filter(isSelectableTarget);
        setError('');
        setNotice('');
        setCases(testCaseResponse.data);
        setTargets(targetResponse.data);
        setSelectedTarget((current) => (
          available.some((target) => target.id === current)
            ? current
            : available[0]?.id ?? ''
        ));
      })
      .catch((cause: unknown) => {
        if (active) {
          setCases([]);
          setTargets([]);
          setSelectedTarget('');
          setResults([]);
          setError(getApiErrorMessage(cause));
        }
      })
      .finally(() => {
        if (active) setLoadedKey(location.key);
      });
    return () => { active = false; };
  }, [location.key]);

  useEffect(() => {
    if (loading || !cases.length) return;
    let active = true;
    loadHistory(cases, selectedTarget)
      .then((history) => {
        if (active) {
          setResults(history);
          setLoadedHistoryKey(historyKey);
        }
      })
      .catch((cause: unknown) => {
        if (active) {
          setResults([]);
          setLoadedHistoryKey(historyKey);
          setError(getApiErrorMessage(cause));
        }
      });
    return () => { active = false; };
  }, [cases, selectedTarget, location.key, loading, historyKey]);

  const refreshHistory = async () => {
    setRefreshing(true);
    setError('');
    setNotice('');
    try {
      const targetResponse = await apiClient.get<Target[]>('/api/targets');
      const available = targetResponse.data.filter(isSelectableTarget);
      const nextTarget = available.some((target) => target.id === selectedTarget)
        ? selectedTarget
        : available[0]?.id ?? '';
      setTargets(targetResponse.data);
      setSelectedTarget(nextTarget);
      const history = await loadHistory(cases, nextTarget);
      setResults(history);
      setLoadedHistoryKey(`${location.key}:${nextTarget}:${cases.map((testCase) => testCase.id).join(',')}`);
      setNotice('Targets and execution history refreshed from the assessment database.');
    } catch (cause: unknown) {
      setError(getApiErrorMessage(cause));
    } finally {
      setRefreshing(false);
    }
  };

  const run = async (testCase: TestCase) => {
    setBusyCase(testCase.id);
    setError('');
    setNotice('');
    try {
      const request = testCase.id === 'RBAC-ANON'
        ? anonymousApiClient.post<Result>(`/api/test-cases/${testCase.id}/execute`, {})
        : apiClient.post<Result>(`/api/test-cases/${testCase.id}/execute`, {
          ...(requiresTarget(testCase) ? { targetId: selectedTarget } : {}),
        });
      const response = await request;
      setResults((previous) => [
        response.data,
        ...previous.filter((result) => result.id !== response.data.id),
      ]);
      setLoadedHistoryKey(historyKey);
      setNotice(
        `${testCase.name} execution saved as ${displayStatus(response.data.status)}`
        + (response.data.isDemo ? ' (simulated demo; no network request).' : '.'),
      );
      try {
        setResults(await loadHistory(cases, selectedTarget));
        setLoadedHistoryKey(historyKey);
      } catch (cause: unknown) {
        setError(`Execution was saved, but history could not be refreshed: ${getApiErrorMessage(cause)}`);
      }
    } catch (cause: unknown) {
      setError(getApiErrorMessage(cause));
    } finally {
      setBusyCase('');
    }
  };

  if (loading) {
    return <p className="text-sm text-slate-400">Loading test cases and targets from the assessment database...</p>;
  }

  return (
    <div className="space-y-6">
      <PageHeading
        title="Reproducible Test Cases"
        description="Run an individual passive check against a selected authorized target and keep a timestamped execution history."
      />
      {error && <ErrorPanel message={error} />}
      {notice && <p role="status" className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-3 text-sm text-emerald-200">{notice}</p>}

      <div className="flex flex-wrap items-end gap-3 rounded-xl border border-slate-800 bg-slate-900/70 p-4">
        <label className="min-w-64 flex-1 text-xs text-slate-400">
          Assessment target
          <select
            value={selectedTarget}
            onChange={(event) => setSelectedTarget(event.target.value)}
            className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 p-2 text-sm text-white"
          >
            <option value="">Select a target</option>
            {authorizedTargets.length > 0 && (
              <optgroup label="Authorized custom targets · live passive checks">
                {authorizedTargets.map((target) => (
                  <option key={target.id} value={target.id}>
                    {targetLabel(target)}
                  </option>
                ))}
              </optgroup>
            )}
            {demoTargets.length > 0 && (
              <optgroup label="Simulated demo targets · simulated fixture execution">
                {demoTargets.map((target) => (
                  <option key={target.id} value={target.id}>
                    {targetLabel(target)}
                  </option>
                ))}
              </optgroup>
            )}
          </select>
        </label>
        {selected && (
          <p className="min-w-48 flex-1 text-xs text-slate-400">
            Selected: <span className="font-medium text-slate-200">{targetLabel(selected)}</span>
            <span className={`ml-2 ${selected.isDemo ? 'text-cyan-300' : 'text-emerald-300'}`}>
              {selected.isDemo ? 'SIMULATED DEMO · no network' : 'LIVE · permission recorded'}
            </span>
          </p>
        )}
        <button
          type="button"
          onClick={refreshHistory}
          disabled={refreshing || historyBusy || !cases.length}
          className="inline-flex items-center gap-2 rounded-lg border border-slate-700 px-3 py-2 text-sm text-slate-200 disabled:opacity-50"
        >
          {refreshing || historyBusy
            ? <LoaderCircle className="h-4 w-4 animate-spin" />
            : <RotateCcw className="h-4 w-4" />}
          {refreshing || historyBusy ? 'Refreshing…' : 'Refresh history'}
        </button>
      </div>

      {!selectableTargets.length && (
        <p className="flex gap-2 rounded-lg border border-amber-500/20 bg-amber-500/5 p-3 text-xs text-amber-100">
          <AlertCircle className="h-4 w-4 shrink-0" />
          <span>
            No target is currently eligible for tests. Select a simulated demo target or record permission for a custom target.{' '}
            <Link className="underline" to="/targets">Open Targets</Link>.
          </span>
        </p>
      )}

      {cases.map((item) => {
        const targetRequired = requiresTarget(item);
        const caseResults = visibleResults
          .filter((result) => result.testCaseId === item.id)
          .filter((result) => targetRequired
            ? result.targetId === selectedTarget
            : result.targetId === null)
          .sort((left, right) => Date.parse(right.executedAt) - Date.parse(left.executedAt));
        const latest = caseResults[0];
        const currentStatus = latest?.status ?? 'pending';

        return (
          <article key={item.id} className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <p className="font-mono text-xs text-cyan-300">{item.id}</p>
                <h3 className="mt-1 font-semibold text-white">{item.name}</h3>
                <p className="mt-2 text-sm text-slate-300">{item.objective}</p>
              </div>
              <button
                type="button"
                onClick={() => run(item)}
                disabled={busyCase === item.id || historyBusy || (targetRequired && !selected)}
                className="inline-flex items-center gap-2 rounded-lg bg-blue-600 px-3 py-2 text-sm text-white disabled:opacity-50"
              >
                {busyCase === item.id
                  ? <LoaderCircle className="h-4 w-4 animate-spin" />
                  : <Play className="h-4 w-4" />}
                {busyCase === item.id ? 'Running…' : latest?.status === 'error' ? 'Retry test' : 'Run test'}
              </button>
            </div>
            <ol className="mt-3 list-inside list-decimal space-y-1 text-xs text-slate-400">
              {item.steps.map((step) => <li key={step}>{step}</li>)}
            </ol>
            <p className="mt-3 text-xs text-slate-500">Expected result: {item.expectedResult}</p>

            <div className="mt-4 rounded-lg border border-slate-800 bg-slate-950/70 p-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <span className={`rounded-full border px-2.5 py-1 text-xs font-medium ${statusClasses(currentStatus)}`}>
                    {historyBusy && !latest ? 'Loading…' : displayStatus(currentStatus)}
                  </span>
                  {latest?.isDemo && <span className="text-[10px] font-semibold text-violet-300">SIMULATED DEMO</span>}
                </div>
                <span className="text-xs text-slate-500">
                  {latest ? new Date(latest.executedAt).toLocaleString() : 'Not executed'}
                </span>
              </div>
              {latest ? (
                <>
                  {targetRequired && selected && <p className="mt-2 text-xs text-slate-400">Target: {targetLabel(selected)}</p>}
                  <p className="mt-2 text-sm text-slate-300">{latest.actualResult}</p>
                  <p className="mt-1 break-words text-xs text-slate-500">Evidence: {latest.evidence || 'No evidence recorded.'}</p>
                  <p className="mt-1 font-mono text-[10px] text-slate-600">Execution ID: {latest.id}</p>
                </>
              ) : (
                <p className="mt-2 text-xs text-slate-500">
                  {historyBusy
                    ? 'Loading execution history...'
                    : targetRequired && !selected
                    ? 'Select an authorized live target or a simulated demo target to run this check.'
                    : 'This test has not been executed for the selected target.'}
                </p>
              )}
            </div>

            {caseResults.length > 1 && (
              <details className="mt-3 rounded-lg border border-slate-800 bg-slate-950/40 p-3">
                <summary className="cursor-pointer text-xs font-medium text-slate-300">
                  Execution history ({caseResults.length})
                </summary>
                <div className="mt-3 space-y-2">
                  {caseResults.slice(1).map((result) => (
                    <div key={result.id} className="border-t border-slate-800 pt-2 text-xs">
                      <div className="flex flex-wrap justify-between gap-2">
                        <span className={`rounded-full border px-2 py-0.5 ${statusClasses(result.status)}`}>
                          {displayStatus(result.status)}
                          {result.isDemo ? ' · DEMO' : ''}
                        </span>
                        <time className="text-slate-500">{new Date(result.executedAt).toLocaleString()}</time>
                      </div>
                      <p className="mt-1 text-slate-300">{result.actualResult}</p>
                      <p className="mt-1 break-words text-slate-500">Evidence: {result.evidence || 'No evidence recorded.'}</p>
                      <p className="mt-1 font-mono text-[10px] text-slate-600">Execution ID: {result.id}</p>
                    </div>
                  ))}
                </div>
              </details>
            )}
          </article>
        );
      })}
    </div>
  );
}
