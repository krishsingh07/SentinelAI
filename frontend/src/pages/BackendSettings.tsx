import { FormEvent, useEffect, useState } from 'react';
import { Activity, UserPlus } from 'lucide-react';
import { apiClient, checkBackendHealth } from '../services/apiClient';
import { getApiErrorMessage } from '../services/apiErrors';
import { authService } from '../services/authService';
import { ErrorPanel, PageHeading } from './ApiDashboard';

interface UserRecord { id: string; name: string; email: string; role: string; organization: string; }

export function BackendSettings() {
  const [health, setHealth] = useState<{ isOnline: boolean; latencyMs: number; message: string } | null>(null);
  const [users, setUsers] = useState<UserRecord[]>([]);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [busy, setBusy] = useState(false);
  const [form, setForm] = useState({ name: '', email: '', password: '', role: 'viewer', organization: '' });
  const isAdmin = authService.getCurrentUser()?.role === 'admin';
  const loadUsers = () => apiClient.get<UserRecord[]>('/api/auth/users').then((response) => setUsers(response.data));

  useEffect(() => {
    checkBackendHealth().then(setHealth);
    if (isAdmin) loadUsers().catch((cause: unknown) => setError(getApiErrorMessage(cause)));
  }, [isAdmin]);

  const checkHealth = async () => {
    const result = await checkBackendHealth();
    setHealth(result);
  };
  const createUser = async (event: FormEvent) => {
    event.preventDefault(); setBusy(true); setError(''); setNotice('');
    try {
      await apiClient.post('/api/auth/users', form);
      setForm({ name: '', email: '', password: '', role: 'viewer', organization: '' });
      setNotice('Account created.');
      await loadUsers();
    } catch (cause) { setError(getApiErrorMessage(cause)); }
    finally { setBusy(false); }
  };
  return (
    <div className="space-y-6">
      <PageHeading title="Settings" description="FastAPI health and role-based account administration." />
      {error && <ErrorPanel message={error} />}
      {notice && <p role="status" className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-3 text-sm text-emerald-200">{notice}</p>}
      <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
        <div className="flex flex-wrap items-center justify-between gap-3"><div className="flex items-center gap-2"><Activity className="h-5 w-5 text-cyan-300" /><h3 className="font-semibold text-white">Backend connection</h3></div><button onClick={checkHealth} type="button" className="rounded-lg border border-slate-700 px-3 py-2 text-sm text-slate-200">Check connection</button></div>
        <p className={`mt-3 text-sm ${health?.isOnline ? 'text-emerald-300' : 'text-amber-200'}`}>{health?.message || 'Checking backend…'}{health?.isOnline ? ` · ${health.latencyMs} ms` : ''}</p>
        <p className="mt-2 text-xs text-slate-500">AI keys remain on the backend. Set GEMINI_API_KEY, AI_API_KEY, or OPENAI_API_KEY and JWT_SECRET in the repository-root .env file; never add keys to frontend settings.</p>
      </section>
      {isAdmin && <><form onSubmit={createUser} className="grid gap-3 rounded-xl border border-slate-800 bg-slate-900/70 p-5 md:grid-cols-2"><h3 className="md:col-span-2 flex items-center gap-2 font-semibold text-white"><UserPlus className="h-4 w-4 text-cyan-300" />Create role account</h3><Input label="Name" value={form.name} onChange={(name) => setForm({ ...form, name })} required /><Input label="Email" type="email" value={form.email} onChange={(email) => setForm({ ...form, email })} required /><Input label="Temporary password (12+ characters)" type="password" value={form.password} onChange={(password) => setForm({ ...form, password })} required minLength={12} /><label className="space-y-1 text-xs text-slate-400">Role<select value={form.role} onChange={(event) => setForm({ ...form, role: event.target.value })} className={inputClass}><option value="admin">Admin</option><option value="security_analyst">Analyst</option><option value="viewer">Viewer</option></select></label><Input label="Organization" value={form.organization} onChange={(organization) => setForm({ ...form, organization })} /><button disabled={busy} className="rounded-lg bg-blue-600 px-4 py-2 text-sm text-white disabled:opacity-50">Create account</button></form>
      <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-5"><h3 className="font-semibold text-white">Registered users</h3><div className="mt-3 space-y-2">{users.map((user) => <div key={user.id} className="flex flex-wrap justify-between gap-2 rounded-lg bg-slate-950 p-3 text-sm"><span className="text-slate-200">{user.name} · {user.email}</span><span className="capitalize text-cyan-200">{user.role.replace('_', ' ')}</span></div>)}</div></section></>}
      {!isAdmin && <p className="rounded-lg border border-slate-800 bg-slate-900/70 p-4 text-sm text-slate-400">Only administrators can create or list role accounts. Admin bootstrap is configured through DEFAULT_ADMIN_EMAIL and DEFAULT_ADMIN_PASSWORD in the repository-root .env file.</p>}
    </div>
  );
}

const inputClass = 'mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white';
function Input({ label, value, onChange, type = 'text', required = false, minLength }: { label: string; value: string; onChange: (value: string) => void; type?: string; required?: boolean; minLength?: number }) {
  return <label className="space-y-1 text-xs text-slate-400">{label}<input type={type} required={required} minLength={minLength} value={value} onChange={(event) => onChange(event.target.value)} className={inputClass} /></label>;
}
