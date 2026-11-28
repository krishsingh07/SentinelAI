import { useEffect, useMemo, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { apiClient } from '../services/apiClient';
import { getApiErrorMessage } from '../services/apiErrors';
import { ErrorPanel, PageHeading } from './ApiDashboard';

interface Finding {
  id: string;
  targetId: string;
  scanId: string;
  testCaseId: string | null;
  name: string;
  category: string;
  severity: string;
  description: string;
  evidence: string;
  remediation: string;
  status: 'open' | 'confirmed' | 'false_positive' | 'resolved';
  detectedAt: string;
  isDemo: boolean;
}

export function FindingsManager() {
  const [searchParams] = useSearchParams();
  const [findings, setFindings] = useState<Finding[]>([]);
  const [severity, setSeverity] = useState('');
  const [status, setStatus] = useState('');
  const [category, setCategory] = useState('');
  const [search, setSearch] = useState(searchParams.get('search') || '');
  const [error, setError] = useState('');

  const loadFindings = () => apiClient.get<Finding[]>('/api/findings').then((response) => setFindings(response.data));
  useEffect(() => { loadFindings().catch((cause: unknown) => setError(getApiErrorMessage(cause))); }, []);
  const categories = useMemo(() => [...new Set(findings.map((item) => item.category))].sort(), [findings]);
  const visible = findings.filter((item) =>
    (!severity || item.severity === severity)
    && (!status || item.status === status)
    && (!category || item.category === category)
    && (!search || `${item.name} ${item.category} ${item.description}`.toLowerCase().includes(search.toLowerCase()))
  );

  const updateStatus = async (finding: Finding, next: Finding['status']) => {
    try {
      await apiClient.patch(`/api/findings/${finding.id}`, { status: next });
      await loadFindings();
    } catch (cause) { setError(getApiErrorMessage(cause)); }
  };

  return (
    <div className="space-y-6">
      <PageHeading title="Vulnerability Findings" description="Observed findings from saved scans. A finding remains open until a user reviews its status." />
      {error && <ErrorPanel message={error} />}
      <div className="grid gap-3 rounded-xl border border-slate-800 bg-slate-900/70 p-4 sm:grid-cols-2 lg:grid-cols-4">
        <label className="space-y-1 text-xs text-slate-400">Search<input value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Name, category, description" className={inputClass} /></label>
        <Select label="Severity" value={severity} onChange={setSeverity} options={['critical', 'high', 'medium', 'low', 'informational']} />
        <Select label="Status" value={status} onChange={setStatus} options={['open', 'confirmed', 'false_positive', 'resolved']} />
        <label className="space-y-1 text-xs text-slate-400">Category<select value={category} onChange={(event) => setCategory(event.target.value)} className={inputClass}><option value="">All categories</option>{categories.map((item) => <option key={item}>{item}</option>)}</select></label>
      </div>
      <div className="space-y-3">
        {visible.map((finding) => (
          <article key={finding.id} className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div><h3 className="font-semibold text-white">{finding.name} {finding.isDemo && <span className="ml-2 rounded bg-violet-500/10 px-2 py-1 text-[10px] font-semibold text-violet-200">SIMULATED DEMO</span>}</h3><p className="mt-1 text-xs text-slate-400">{finding.category} · Target {finding.targetId} · Test {finding.testCaseId || '—'}</p></div>
              <div className="flex items-center gap-2">
                <SeverityTag severity={finding.severity} />
                <select
                  aria-label={`Update status for ${finding.name}`}
                  value={finding.status}
                  onChange={(event) => updateStatus(finding, event.target.value as Finding['status'])}
                  className="rounded-md border border-slate-700 bg-slate-950 px-2 py-1 text-xs text-white capitalize"
                >
                  <option value="open">Open</option>
                  <option value="confirmed">Confirmed</option>
                  <option value="false_positive">False Positive</option>
                  <option value="resolved">Resolved</option>
                </select>
              </div>
            </div>
            <p className="mt-3 text-sm text-slate-300">{finding.description}</p>
            <p className="mt-3 break-words rounded bg-slate-950 p-3 text-xs text-slate-400"><strong className="text-slate-300">Evidence:</strong> {finding.evidence}</p>
            <p className="mt-2 text-sm text-cyan-200"><strong>Suggested remediation:</strong> {finding.remediation}</p>
            <p className="mt-2 text-xs text-slate-500">Detected {new Date(finding.detectedAt).toLocaleString()} · Scan {finding.scanId}</p>
          </article>
        ))}
        {!visible.length && <p className="rounded-xl border border-dashed border-slate-700 p-8 text-center text-sm text-slate-400">No findings match these filters. Unverified results are not automatically marked false positive.</p>}
      </div>
    </div>
  );
}

const inputClass = 'mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white';
function Select({ label, value, onChange, options }: { label: string; value: string; onChange: (value: string) => void; options: string[] }) {
  return <label className="space-y-1 text-xs text-slate-400">{label}<select value={value} onChange={(event) => onChange(event.target.value)} className={inputClass}><option value="">All {label.toLowerCase()}</option>{options.map((item) => <option key={item} value={item}>{item.replace('_', ' ')}</option>)}</select></label>;
}
function SeverityTag({ severity }: { severity: string }) {
  return <span className="rounded-full bg-amber-500/10 px-2.5 py-1 text-xs font-semibold capitalize text-amber-200">{severity}</span>;
}
