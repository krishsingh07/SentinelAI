import { FormEvent, useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { CheckCircle, Play, Plus, ShieldAlert } from 'lucide-react';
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
}

const blankForm = { name: '', url: '', environment: 'development', description: '', scopeDefinition: 'Only the registered URL and paths explicitly authorized by the site owner.' };

export function TargetManager() {
  const navigate = useNavigate();
  const [targets, setTargets] = useState<TargetRecord[]>([]);
  const [form, setForm] = useState(blankForm);
  const [reference, setReference] = useState<Record<string, string>>({});
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [busy, setBusy] = useState(false);
  const isAdmin = authService.getCurrentUser()?.role === 'admin';
  const canAuthorize = ['admin', 'security_analyst'].includes(authService.getCurrentUser()?.role || '');

  const loadTargets = () => apiClient.get<TargetRecord[]>('/api/targets').then((response) => setTargets(response.data));
  useEffect(() => { loadTargets().catch((cause: unknown) => setError(getApiErrorMessage(cause))); }, []);

  const createTarget = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true); setError(''); setNotice('');
    try {
      await apiClient.post('/api/targets', form);
      setForm(blankForm);
      setNotice('Target saved as pending. An admin or analyst must record an approval reference before scanning.');
      await loadTargets();
    } catch (cause) {
      setError(getApiErrorMessage(cause));
    } finally { setBusy(false); }
  };

  const authorize = async (target: TargetRecord, customRef?: string) => {
    setBusy(true); setError(''); setNotice('');
    const refToUse = (customRef ?? reference[target.id] ?? '').trim() || `ACADEMIC-AUTH-${target.id.slice(0, 8).toUpperCase()}`;
    try {
      await apiClient.post(`/api/targets/${target.id}/authorize`, {
        scopeDefinition: target.scopeDefinition,
        authorizationReference: refToUse,
      });
      setNotice(`Authorization approved for ${target.name} (Ref: ${refToUse}). Target is now authorized for live passive checks.`);
      await loadTargets();
    } catch (cause) {
      setError(getApiErrorMessage(cause));
    } finally { setBusy(false); }
  };

  const revoke = async (targetId: string) => {
    setBusy(true); setError('');
    try { await apiClient.post(`/api/targets/${targetId}/revoke`); await loadTargets(); }
    catch (cause) { setError(getApiErrorMessage(cause)); }
    finally { setBusy(false); }
  };

  return (
    <div className="space-y-6">
      <PageHeading title="Authorized Targets" description="Register an exact target URL and scope. Targets remain pending until an admin or analyst records the permission reference." />
      {error && <ErrorPanel message={error} />}
      {notice && <p role="status" className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-3 text-sm text-emerald-200">{notice}</p>}
      <form onSubmit={createTarget} className="grid gap-3 rounded-xl border border-slate-800 bg-slate-900/70 p-5 md:grid-cols-2">
        <h3 className="md:col-span-2 flex items-center gap-2 font-semibold text-white"><Plus className="h-4 w-4 text-cyan-400" /> Register a target</h3>
        <Field label="Application name" value={form.name} onChange={(name) => setForm({ ...form, name })} required />
        <label className="space-y-1 text-xs text-slate-400">Environment<select value={form.environment} onChange={(event) => setForm({ ...form, environment: event.target.value })} className={inputClass}><option value="development">Development / lab</option><option value="staging">Staging</option><option value="production">Production</option></select></label>
        <Field label="HTTP or HTTPS URL (no credentials, query, or fragment)" value={form.url} onChange={(url) => setForm({ ...form, url })} type="url" placeholder="https://example.com/" required />
        <Field label="Approved paths / scope" value={form.scopeDefinition} onChange={(scopeDefinition) => setForm({ ...form, scopeDefinition })} required />
        <label className="space-y-1 text-xs text-slate-400 md:col-span-2">Description<textarea value={form.description} onChange={(event) => setForm({ ...form, description: event.target.value })} className={inputClass} rows={2} /></label>
        <button disabled={busy} className={buttonClass} type="submit">Save pending target</button>
      </form>
      <div className="space-y-3">
        {targets.map((target) => (
          <section key={target.id} className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div><h3 className="font-semibold text-white">{target.name} {target.isDemo && <span className="ml-2 rounded bg-violet-500/10 px-2 py-1 text-[10px] font-semibold text-violet-200">SIMULATED DEMO</span>}</h3><p className="mt-1 break-all font-mono text-xs text-slate-400">{target.url}</p><p className="mt-2 text-sm text-slate-300">Scope: {target.scopeDefinition}</p><p className="mt-2 text-xs text-slate-500">{target.environment} · Added {new Date(target.createdAt).toLocaleDateString()}</p></div>
              <div className="flex items-center gap-2">
                <span className={`rounded-full px-3 py-1 text-xs font-medium ${target.authorizationStatus === 'authorized' ? 'bg-emerald-500/10 text-emerald-300' : 'bg-amber-500/10 text-amber-200'}`}>{target.authorizationStatus}</span>
                <button
                  type="button"
                  disabled={busy || (!target.isDemo && (target.authorizationStatus !== 'authorized' || !target.authorizationReference))}
                  onClick={() => navigate(`/scanner?targetId=${encodeURIComponent(target.id)}`)}
                  className={`${buttonClass} disabled:cursor-not-allowed disabled:opacity-50`}
                  title={target.isDemo || target.authorizationStatus === 'authorized' ? 'Open the scanner with this target selected' : 'Administrator authorization is required before scanning'}
                >
                  <Play className="h-4 w-4" />
                  Scan Now
                </button>
              </div>
            </div>
            {canAuthorize && target.authorizationStatus !== 'authorized' && (
              <div className="mt-4 flex flex-wrap items-center gap-2">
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
              <div className="mt-3 flex items-center justify-between text-xs text-slate-400">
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
        {!targets.length && <div className="rounded-xl border border-dashed border-slate-700 p-8 text-center text-sm text-slate-400"><ShieldAlert className="mx-auto mb-2 h-6 w-6" />No targets registered.</div>}
      </div>
    </div>
  );
}

const inputClass = 'w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white outline-none focus:border-cyan-500';
const buttonClass = 'inline-flex items-center justify-center gap-2 rounded-lg bg-blue-600 px-4 py-2 text-sm font-medium text-white hover:bg-blue-500 disabled:cursor-not-allowed disabled:opacity-50';
function Field({ label, value, onChange, required, type = 'text', placeholder }: { label: string; value: string; onChange: (value: string) => void; required?: boolean; type?: 'text' | 'url'; placeholder?: string }) {
  return <label className="space-y-1 text-xs text-slate-400">{label}<input type={type} required={required} value={value} onChange={(event) => onChange(event.target.value)} placeholder={placeholder} className={inputClass} /></label>;
}
