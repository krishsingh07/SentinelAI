import { FormEvent, useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  AlertTriangle,
  Archive,
  CheckCircle,
  Play,
  Plus,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  X
} from 'lucide-react';
import { apiClient } from '../services/apiClient';
import { getApiErrorMessage } from '../services/apiErrors';
import { authService } from '../services/authService';
import { ErrorPanel, PageHeading } from './ApiDashboard';

interface TargetRecord {
  id: string;
  name: string;
  url: string;
  environment: string;
  description: string;
  scopeDefinition: string;
  authorizationStatus: string;
  authorizationReference: string | null;
  authorizationDate: string | null;
  createdAt: string;
  tags: string[];
  isDemo: boolean;
  isArchived?: boolean;
  archivedAt?: string | null;
  previousAuthorizationStatus?: string | null;
}

const blankForm = {
  name: '',
  url: '',
  environment: 'development',
  description: '',
  scopeDefinition: 'Only the registered URL and paths explicitly authorized by the site owner.'
};

export function TargetManager() {
  const navigate = useNavigate();
  const [activeTargets, setActiveTargets] = useState<TargetRecord[]>([]);
  const [archivedTargets, setArchivedTargets] = useState<TargetRecord[]>([]);
  const [currentTab, setCurrentTab] = useState<'active' | 'archived'>('active');
  const [form, setForm] = useState(blankForm);
  const [reference, setReference] = useState<Record<string, string>>({});
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [busy, setBusy] = useState(false);
  const [targetToArchive, setTargetToArchive] = useState<TargetRecord | null>(null);

  const currentUser = authService.getCurrentUser();
  const isAdmin = currentUser?.role === 'admin';
  const canAuthorize = ['admin', 'security_analyst'].includes(currentUser?.role || '');

  const loadAllTargets = async () => {
    try {
      const [activeRes, archivedRes] = await Promise.all([
        apiClient.get<TargetRecord[]>('/api/targets'),
        apiClient.get<TargetRecord[]>('/api/targets?archived=true'),
      ]);
      setActiveTargets(activeRes.data);
      setArchivedTargets(archivedRes.data);
    } catch (cause) {
      setError(getApiErrorMessage(cause));
    }
  };

  useEffect(() => {
    loadAllTargets();
  }, []);

  const createTarget = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError('');
    setNotice('');
    try {
      await apiClient.post('/api/targets', form);
      setForm(blankForm);
      setNotice('Target saved as pending. An admin or analyst must record an approval reference before scanning.');
      await loadAllTargets();
    } catch (cause) {
      setError(getApiErrorMessage(cause));
    } finally {
      setBusy(false);
    }
  };

  const authorize = async (target: TargetRecord, customRef?: string) => {
    setBusy(true);
    setError('');
    setNotice('');
    const refToUse = (customRef ?? reference[target.id] ?? '').trim() || `ACADEMIC-AUTH-${target.id.slice(0, 8).toUpperCase()}`;
    try {
      await apiClient.post(`/api/targets/${target.id}/authorize`, {
        scopeDefinition: target.scopeDefinition,
        authorizationReference: refToUse,
      });
      setNotice(`Authorization approved for ${target.name} (Ref: ${refToUse}). Target is now authorized for live passive checks.`);
      await loadAllTargets();
    } catch (cause) {
      setError(getApiErrorMessage(cause));
    } finally {
      setBusy(false);
    }
  };

  const revoke = async (targetId: string) => {
    setBusy(true);
    setError('');
    setNotice('');
    try {
      await apiClient.post(`/api/targets/${targetId}/revoke`);
      setNotice('Target authorization revoked successfully.');
      await loadAllTargets();
    } catch (cause) {
      setError(getApiErrorMessage(cause));
    } finally {
      setBusy(false);
    }
  };

  const confirmArchive = async () => {
    if (!targetToArchive) return;
    setBusy(true);
    setError('');
    setNotice('');
    try {
      await apiClient.delete(`/api/targets/${targetToArchive.id}`);
      setNotice('Target archived successfully');
      setTargetToArchive(null);
      await loadAllTargets();
    } catch (cause) {
      setError(getApiErrorMessage(cause));
    } finally {
      setBusy(false);
    }
  };

  const restoreTarget = async (target: TargetRecord) => {
    setBusy(true);
    setError('');
    setNotice('');
    try {
      await apiClient.post(`/api/targets/${target.id}/restore`);
      setNotice('Target restored successfully');
      await loadAllTargets();
    } catch (cause) {
      setError(getApiErrorMessage(cause));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <PageHeading
        title="Target Management & Scope Control"
        description="Register and manage authorized target applications. Deleted targets are safely archived to preserve historical scans and evidence."
      />

      {error && <ErrorPanel message={error} />}
      {notice && (
        <div role="status" className="flex items-center justify-between rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-3 text-sm text-emerald-200">
          <span>{notice}</span>
          <button onClick={() => setNotice('')} className="text-emerald-400 hover:text-emerald-200">
            <X className="h-4 w-4" />
          </button>
        </div>
      )}

      {/* Target Registration Form */}
      <form onSubmit={createTarget} className="grid gap-3 rounded-xl border border-slate-800 bg-slate-900/70 p-5 md:grid-cols-2 shadow-sm">
        <h3 className="md:col-span-2 flex items-center gap-2 font-semibold text-white">
          <Plus className="h-4 w-4 text-cyan-400" /> Register a Target
        </h3>
        <Field label="Application name" value={form.name} onChange={(name) => setForm({ ...form, name })} required />
        <label className="space-y-1 text-xs text-slate-400">
          Environment
          <select
            value={form.environment}
            onChange={(event) => setForm({ ...form, environment: event.target.value })}
            className={inputClass}
          >
            <option value="development">Development / lab</option>
            <option value="staging">Staging</option>
            <option value="production">Production</option>
          </select>
        </label>
        <Field
          label="HTTP or HTTPS URL (no credentials, query, or fragment)"
          value={form.url}
          onChange={(url) => setForm({ ...form, url })}
          type="url"
          placeholder="https://example.com/"
          required
        />
        <Field
          label="Approved paths / scope"
          value={form.scopeDefinition}
          onChange={(scopeDefinition) => setForm({ ...form, scopeDefinition })}
          required
        />
        <label className="space-y-1 text-xs text-slate-400 md:col-span-2">
          Description
          <textarea
            value={form.description}
            onChange={(event) => setForm({ ...form, description: event.target.value })}
            className={inputClass}
            rows={2}
          />
        </label>
        <div className="md:col-span-2 flex justify-end">
          <button disabled={busy} className={buttonClass} type="submit">
            Save Pending Target
          </button>
        </div>
      </form>

      {/* Tabs Navigation */}
      <div className="flex items-center gap-2 border-b border-slate-800 pb-2">
        <button
          type="button"
          onClick={() => setCurrentTab('active')}
          className={`flex items-center gap-2 rounded-lg px-4 py-2 text-sm font-medium transition-all ${
            currentTab === 'active'
              ? 'border border-cyan-500/40 bg-cyan-500/10 text-cyan-300'
              : 'text-slate-400 hover:bg-slate-800/60 hover:text-slate-200'
          }`}
        >
          <ShieldCheck className="h-4 w-4 text-cyan-400" />
          Active Targets
          <span className="ml-1 rounded-full bg-slate-800 px-2 py-0.5 text-xs text-slate-300 font-mono">
            {activeTargets.length}
          </span>
        </button>

        <button
          type="button"
          onClick={() => setCurrentTab('archived')}
          className={`flex items-center gap-2 rounded-lg px-4 py-2 text-sm font-medium transition-all ${
            currentTab === 'archived'
              ? 'border border-amber-500/40 bg-amber-500/10 text-amber-300'
              : 'text-slate-400 hover:bg-slate-800/60 hover:text-slate-200'
          }`}
        >
          <Archive className="h-4 w-4 text-amber-400" />
          Archived Targets
          <span className="ml-1 rounded-full bg-slate-800 px-2 py-0.5 text-xs text-slate-300 font-mono">
            {archivedTargets.length}
          </span>
        </button>
      </div>

      {/* Tab 1: Active Targets */}
      {currentTab === 'active' && (
        <div className="space-y-3">
          {activeTargets.map((target) => (
            <section
              key={target.id}
              className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 transition-colors hover:border-slate-700/80"
            >
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <h3 className="flex items-center gap-2 font-semibold text-white">
                    {target.name}
                    {target.isDemo && (
                      <span className="rounded bg-violet-500/10 px-2 py-0.5 text-[10px] font-semibold text-violet-300 border border-violet-500/20">
                        SIMULATED DEMO
                      </span>
                    )}
                  </h3>
                  <p className="mt-1 break-all font-mono text-xs text-slate-400">{target.url}</p>
                  <p className="mt-2 text-sm text-slate-300">Scope: {target.scopeDefinition}</p>
                  <p className="mt-2 text-xs text-slate-500">
                    <span className="capitalize">{target.environment}</span> · Registered{' '}
                    {new Date(target.createdAt).toLocaleDateString()}
                  </p>
                </div>

                <div className="flex items-center gap-2">
                  <span
                    className={`rounded-full px-3 py-1 text-xs font-medium border ${
                      target.authorizationStatus === 'authorized'
                        ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
                        : target.authorizationStatus === 'unauthorized'
                        ? 'border-rose-500/30 bg-rose-500/10 text-rose-300'
                        : 'border-amber-500/30 bg-amber-500/10 text-amber-200'
                    }`}
                  >
                    {target.authorizationStatus}
                  </span>

                  <button
                    type="button"
                    disabled={
                      busy || (!target.isDemo && (target.authorizationStatus !== 'authorized' || !target.authorizationReference))
                    }
                    onClick={() => navigate(`/scanner?targetId=${encodeURIComponent(target.id)}`)}
                    className={`${buttonClass} disabled:cursor-not-allowed disabled:opacity-50 text-xs px-3 py-1.5`}
                    title={
                      target.isDemo || target.authorizationStatus === 'authorized'
                        ? 'Open the scanner with this target selected'
                        : 'Administrator authorization is required before scanning'
                    }
                  >
                    <Play className="h-3.5 w-3.5" />
                    Scan Now
                  </button>

                  {/* Delete / Automatic Archive Trigger */}
                  <button
                    type="button"
                    disabled={busy || !isAdmin}
                    onClick={() => setTargetToArchive(target)}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800/80 px-2.5 py-1.5 text-xs font-medium text-slate-300 transition-colors hover:border-rose-500/50 hover:bg-rose-500/10 hover:text-rose-200 disabled:cursor-not-allowed disabled:opacity-40"
                    title={isAdmin ? 'Delete target (moves to Archived Targets)' : 'Admin role required to archive targets'}
                  >
                    <Trash2 className="h-3.5 w-3.5 text-rose-400" />
                    Delete
                  </button>
                </div>
              </div>

              {/* Authorize Controls */}
              {canAuthorize && target.authorizationStatus !== 'authorized' && (
                <div className="mt-4 flex flex-wrap items-center gap-2 border-t border-slate-800/60 pt-3">
                  <input
                    value={reference[target.id] || ''}
                    onChange={(event) => setReference({ ...reference, [target.id]: event.target.value })}
                    placeholder="Optional approval note (defaults to ACADEMIC-AUTH)"
                    className={`${inputClass} min-w-56 flex-1 text-xs`}
                  />
                  <button
                    disabled={busy}
                    onClick={() => authorize(target)}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3.5 py-2 text-xs font-semibold text-white shadow-glow-sm hover:bg-emerald-500 disabled:opacity-50"
                    type="button"
                    title="Immediately approve target for live assessment"
                  >
                    <CheckCircle className="h-4 w-4" /> 1-Click Authorize
                  </button>
                </div>
              )}

              {canAuthorize && target.authorizationStatus === 'authorized' && !target.isDemo && (
                <div className="mt-3 flex items-center justify-between text-xs text-slate-400 border-t border-slate-800/60 pt-2">
                  <span className="font-mono text-[11px] text-emerald-400">
                    Approved Ref: {target.authorizationReference || 'ACADEMIC-OWNER-APPROVAL'}
                  </span>
                  {isAdmin && (
                    <button
                      disabled={busy}
                      onClick={() => revoke(target.id)}
                      type="button"
                      className="text-xs text-rose-300 hover:text-rose-200 transition-colors"
                    >
                      Revoke authorization
                    </button>
                  )}
                </div>
              )}
            </section>
          ))}

          {!activeTargets.length && (
            <div className="rounded-xl border border-dashed border-slate-700 p-8 text-center text-sm text-slate-400">
              <ShieldAlert className="mx-auto mb-2 h-6 w-6 text-slate-500" />
              No active targets registered.
            </div>
          )}
        </div>
      )}

      {/* Tab 2: Archived Targets */}
      {currentTab === 'archived' && (
        <div className="space-y-3">
          <div className="rounded-lg border border-amber-500/20 bg-amber-500/5 p-3 text-xs text-amber-200/90 flex items-center gap-2">
            <Archive className="h-4 w-4 text-amber-400 shrink-0" />
            <span>
              Archived targets cannot be scanned. Historical findings, test logs, and reports are safely preserved. Only administrators can restore them.
            </span>
          </div>

          {archivedTargets.map((target) => (
            <section
              key={target.id}
              className="rounded-xl border border-slate-800/80 bg-slate-900/40 p-5 transition-colors hover:border-slate-700"
            >
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="space-y-1">
                  <div className="flex items-center gap-2">
                    <h3 className="font-semibold text-slate-300">{target.name}</h3>
                    <span className="rounded border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 text-[10px] font-semibold text-amber-300">
                      ARCHIVED
                    </span>
                    {target.isDemo && (
                      <span className="rounded bg-violet-500/10 px-2 py-0.5 text-[10px] font-semibold text-violet-300">
                        DEMO
                      </span>
                    )}
                  </div>
                  <p className="break-all font-mono text-xs text-slate-400">{target.url}</p>
                  <p className="text-xs text-slate-400">
                    Environment:{' '}
                    <span className="capitalize text-slate-300">{target.environment}</span> · Scope:{' '}
                    <span className="text-slate-300">{target.scopeDefinition}</span>
                  </p>
                  <div className="flex flex-wrap items-center gap-3 pt-1 text-xs text-slate-500">
                    <span>
                      Archived Date:{' '}
                      <strong className="text-slate-300">
                        {target.archivedAt ? new Date(target.archivedAt).toLocaleString() : 'Recently'}
                      </strong>
                    </span>
                    <span>·</span>
                    <span>
                      Original Status:{' '}
                      <span
                        className={`capitalize font-medium ${
                          (target.previousAuthorizationStatus || target.authorizationStatus) === 'authorized'
                            ? 'text-emerald-400'
                            : 'text-amber-400'
                        }`}
                      >
                        {target.previousAuthorizationStatus || target.authorizationStatus}
                      </span>
                    </span>
                  </div>
                </div>

                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    disabled={busy || !isAdmin}
                    onClick={() => restoreTarget(target)}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-3 py-1.5 text-xs font-semibold text-cyan-300 transition-colors hover:bg-cyan-500/20 disabled:cursor-not-allowed disabled:opacity-40"
                    title={isAdmin ? 'Restore target to active status' : 'Admin role required to restore targets'}
                  >
                    <RotateCcw className="h-3.5 w-3.5" />
                    Restore Target
                  </button>
                </div>
              </div>
            </section>
          ))}

          {!archivedTargets.length && (
            <div className="rounded-xl border border-dashed border-slate-700/60 p-8 text-center text-sm text-slate-400">
              <Archive className="mx-auto mb-2 h-6 w-6 text-slate-500" />
              No archived targets found.
            </div>
          )}
        </div>
      )}

      {/* Delete / Archive Confirmation Dialog Modal */}
      {targetToArchive && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 backdrop-blur-sm p-4">
          <div className="w-full max-w-md rounded-2xl border border-slate-700 bg-slate-900 p-6 shadow-2xl space-y-4">
            <div className="flex items-start gap-3">
              <div className="rounded-full bg-amber-500/10 p-2.5 text-amber-400 border border-amber-500/20">
                <AlertTriangle className="h-6 w-6" />
              </div>
              <div className="space-y-1">
                <h3 className="text-lg font-semibold text-white">Archive Target</h3>
                <p className="text-xs text-slate-400">
                  Target: <span className="font-mono text-cyan-300">{targetToArchive.name}</span> ({targetToArchive.url})
                </p>
              </div>
            </div>

            <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-4 text-xs text-slate-300 space-y-2">
              <p className="leading-relaxed">
                This target will be <strong>moved to Archived Targets</strong> instead of being permanently deleted.
              </p>
              <ul className="list-disc list-inside space-y-1 text-slate-400">
                <li>Historical scans, findings, and reports will remain fully accessible.</li>
                <li>New scans cannot be executed against this target while archived.</li>
                <li>An administrator can restore the target at any time.</li>
              </ul>
            </div>

            <div className="flex items-center justify-end gap-3 pt-2">
              <button
                type="button"
                disabled={busy}
                onClick={() => setTargetToArchive(null)}
                className="rounded-lg border border-slate-700 px-4 py-2 text-xs font-medium text-slate-300 hover:bg-slate-800"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={busy}
                onClick={confirmArchive}
                className="inline-flex items-center gap-1.5 rounded-lg bg-amber-600 px-4 py-2 text-xs font-semibold text-white hover:bg-amber-500 shadow-glow-sm disabled:opacity-50"
              >
                <Archive className="h-4 w-4" />
                Confirm Archive
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

const inputClass =
  'w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white outline-none focus:border-cyan-500';
const buttonClass =
  'inline-flex items-center justify-center gap-2 rounded-lg bg-blue-600 px-4 py-2 text-sm font-medium text-white hover:bg-blue-500 disabled:cursor-not-allowed disabled:opacity-50';

function Field({
  label,
  value,
  onChange,
  required,
  type = 'text',
  placeholder
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  required?: boolean;
  type?: 'text' | 'url';
  placeholder?: string;
}) {
  return (
    <label className="space-y-1 text-xs text-slate-400">
      {label}
      <input
        type={type}
        required={required}
        value={value}
        onChange={(event) => onChange(event.target.value)}
        placeholder={placeholder}
        className={inputClass}
      />
    </label>
  );
}
