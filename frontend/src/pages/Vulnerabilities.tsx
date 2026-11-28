import React, { useState, useEffect } from 'react';
import { useSearchParams, useNavigate } from 'react-router-dom';
import {
  ShieldAlert,
  Search,
  Filter,
  ArrowUpDown,
  ExternalLink,
  Bot,
  FileCheck2,
  CheckCircle,
  Clock,
  Layers,
  ChevronDown,
  Trash2,
  Edit3,
  Copy,
  Info,
  Plus
} from 'lucide-react';
import { useApp } from '../context/AppContext';
import {
  Vulnerability,
  Severity,
  VulnerabilityStatus,
  ReproducibilityStatus,
  ValidationStatus
} from '../types';
import { SeverityBadge } from '../components/common/SeverityBadge';
import { StatusBadge } from '../components/common/StatusBadge';
import { SearchBar } from '../components/common/SearchBar';
import { FilterDropdown } from '../components/common/FilterDropdown';
import { Modal } from '../components/common/Modal';
import { DataTable, Column } from '../components/common/DataTable';
import { ConfirmationDialog } from '../components/common/ConfirmationDialog';

export const Vulnerabilities: React.FC = () => {
  const [searchParams] = useSearchParams();
  const navigate = useNavigate();

  const querySearch = searchParams.get('search') || '';
  const querySeverity = searchParams.get('severity') || 'ALL';
  const queryStatus = searchParams.get('status') || 'ALL';

  const {
    targets,
    vulnerabilities,
    addVulnerability,
    updateVulnStatus,
    updateVulnReproducibility,
    updateVulnValidation,
    deleteVulnerability,
    showToast
  } = useApp();

  const [searchTerm, setSearchTerm] = useState(querySearch);
  const [severityFilter, setSeverityFilter] = useState(querySeverity.toUpperCase());
  const [statusFilter, setStatusFilter] = useState(queryStatus.toUpperCase());
  const [categoryFilter, setCategoryFilter] = useState('ALL');
  const [sortBy, setSortBy] = useState<'severity' | 'cvss' | 'date' | 'name'>('severity');
  const [sortOrder, setSortOrder] = useState<'asc' | 'desc'>('desc');

  // Modal states
  const [isAddModalOpen, setIsAddModalOpen] = useState(false);
  const [selectedVuln, setSelectedVuln] = useState<Vulnerability | null>(null);
  const [vulnToDelete, setVulnToDelete] = useState<Vulnerability | null>(null);

  // Form State for new manual finding
  const [formName, setFormName] = useState('');
  const [formSeverity, setFormSeverity] = useState<Severity>('high');
  const [formTargetId, setFormTargetId] = useState('');
  const [formCategory, setFormCategory] = useState('CWE-79: Cross-Site Scripting (XSS)');
  const [formComponent, setFormComponent] = useState('/api/v1/resource');
  const [formDescription, setFormDescription] = useState('');
  const [formRisk, setFormRisk] = useState('');
  const [formSteps, setFormSteps] = useState('');
  const [formRemediation, setFormRemediation] = useState('');
  const [formCvss, setFormCvss] = useState(7.5);
  const [formCwe, setFormCwe] = useState('CWE-79');

  const handleOpenAddModal = () => {
    setFormTargetId(targets[0]?.id || '');
    setFormName('');
    setFormSeverity('high');
    setFormCategory('CWE-79: Cross-Site Scripting (XSS)');
    setFormComponent('/api/v1/');
    setFormDescription('');
    setFormRisk('');
    setFormSteps('1. Issue request with test payload\n2. Inspect server response\n3. Confirm unauthorized execution');
    setFormRemediation('');
    setFormCvss(7.5);
    setFormCwe('CWE-79');
    setIsAddModalOpen(true);
  };

  const handleCreateFinding = async (e: React.FormEvent) => {
    e.preventDefault();
    const t = targets.find(item => item.id === formTargetId) || targets[0];
    if (!formName || !t) return;

    await addVulnerability({
      targetId: t.id,
      targetName: t.name,
      name: formName,
      severity: formSeverity,
      category: formCategory,
      status: 'open',
      reproducibilityStatus: 'reproducible',
      validationStatus: 'validated',
      affectedComponent: formComponent,
      urlPath: `${t.url}${formComponent}`,
      description: formDescription || 'Manually documented security finding during exploratory testing.',
      riskExplanation: formRisk || 'Exposes application component to unauthorized actions.',
      reproductionSteps: formSteps.split('\n').filter(Boolean),
      recommendedRemediation: formRemediation || 'Implement defensive input validation and context-aware escaping.',
      cvssScore: Number(formCvss),
      cwe: formCwe
    });

    setIsAddModalOpen(false);
  };

  // Sync URL search params
  useEffect(() => {
    if (querySearch) setSearchTerm(querySearch);
    if (querySeverity && querySeverity !== 'ALL') setSeverityFilter(querySeverity.toUpperCase());
    if (queryStatus && queryStatus !== 'ALL') setStatusFilter(queryStatus.toUpperCase());
  }, [querySearch, querySeverity, queryStatus]);

  // Unique categories for filter dropdown
  const categories = Array.from(
    new Set(vulnerabilities.map((v) => v.category.split(':')[0].trim()))
  );

  // Severity weight helper for sorting
  const severityWeight: Record<Severity, number> = {
    critical: 5,
    high: 4,
    medium: 3,
    low: 2,
    informational: 1
  };

  // Filter & Sort
  const filteredAndSorted = vulnerabilities
    .filter((v) => {
      const matchesSearch =
        v.name.toLowerCase().includes(searchTerm.toLowerCase()) ||
        v.targetName.toLowerCase().includes(searchTerm.toLowerCase()) ||
        v.cwe.toLowerCase().includes(searchTerm.toLowerCase()) ||
        v.affectedComponent.toLowerCase().includes(searchTerm.toLowerCase());

      const matchesSeverity =
        severityFilter === 'ALL' || v.severity.toUpperCase() === severityFilter;

      const matchesStatus =
        statusFilter === 'ALL' || v.status.toUpperCase() === statusFilter;

      const matchesCategory =
        categoryFilter === 'ALL' || v.category.includes(categoryFilter);

      return matchesSearch && matchesSeverity && matchesStatus && matchesCategory;
    })
    .sort((a, b) => {
      let comparison = 0;
      if (sortBy === 'severity') {
        comparison = severityWeight[b.severity] - severityWeight[a.severity];
      } else if (sortBy === 'cvss') {
        comparison = b.cvssScore - a.cvssScore;
      } else if (sortBy === 'date') {
        comparison = new Date(b.discoveryDate).getTime() - new Date(a.discoveryDate).getTime();
      } else if (sortBy === 'name') {
        comparison = a.name.localeCompare(b.name);
      }
      return sortOrder === 'asc' ? -comparison : comparison;
    });

  const columns: Column<Vulnerability>[] = [
    {
      key: 'severity',
      header: 'Severity',
      width: '120px',
      render: (v) => (
        <div className="flex items-center gap-1.5">
          <SeverityBadge severity={v.severity} size="sm" />
          <span className="font-mono text-[10px] text-slate-500 font-semibold">{v.cvssScore}</span>
        </div>
      )
    },
    {
      key: 'name',
      header: 'Vulnerability Name',
      render: (v) => (
        <div>
          <span className="font-semibold text-white hover:text-blue-400 transition-colors block text-xs sm:text-sm">
            {v.name}
          </span>
          <span className="font-mono text-[11px] text-slate-400 block mt-0.5">
            {v.affectedComponent}
          </span>
        </div>
      )
    },
    {
      key: 'cwe',
      header: 'Category / CWE',
      width: '180px',
      render: (v) => (
        <div className="max-w-[170px] truncate">
          <span className="font-mono text-xs text-blue-300 block">{v.cwe}</span>
          <span className="text-[11px] text-slate-400 truncate block">{v.category.split(':')[1] || v.category}</span>
        </div>
      )
    },
    {
      key: 'targetName',
      header: 'Affected Target',
      width: '180px',
      render: (v) => (
        <div className="max-w-[170px] truncate">
          <span className="font-medium text-slate-200 block truncate">{v.targetName}</span>
          <span className="text-[10px] text-slate-500 font-mono block truncate">{v.urlPath}</span>
        </div>
      )
    },
    {
      key: 'status',
      header: 'Status',
      width: '130px',
      render: (v) => <StatusBadge status={v.status} size="sm" />
    },
    {
      key: 'reproducibility',
      header: 'Reproducibility',
      width: '130px',
      render: (v) => <StatusBadge status={v.reproducibilityStatus} size="sm" />
    },
    {
      key: 'date',
      header: 'Discovered',
      width: '110px',
      align: 'right',
      render: (v) => <span className="text-xs text-slate-400 font-mono">{v.discoveryDate}</span>
    }
  ];

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold text-white tracking-wide">Vulnerability Inventory</h2>
          <p className="text-xs text-slate-400 mt-1">
            Prioritize remediation, verify reproduction steps, and trigger AI remediation guidance.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={handleOpenAddModal}
            className="flex items-center gap-1.5 rounded-xl bg-blue-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-blue-500 transition-all shadow-glow-sm"
          >
            <Plus className="h-4 w-4" />
            Add Finding
          </button>
          <button
            onClick={() => navigate('/ai-analysis')}
            className="flex items-center gap-1.5 rounded-xl border border-purple-500/30 bg-purple-500/10 px-3.5 py-2 text-xs font-semibold text-purple-300 hover:bg-purple-500/20 transition-all shadow-glow-purple"
          >
            <Bot className="h-4 w-4 text-purple-400" />
            AI Explainer
          </button>
        </div>
      </div>

      {/* Filter Toolbar */}
      <div className="glass-card rounded-xl border border-slate-800 p-3.5 flex flex-col md:flex-row items-stretch md:items-center justify-between gap-3">
        <SearchBar
          value={searchTerm}
          onChange={setSearchTerm}
          placeholder="Filter by vulnerability name, target, CWE or path..."
          className="flex-1"
        />

        <div className="flex flex-wrap items-center gap-2">
          <FilterDropdown
            label="Severity"
            value={severityFilter}
            onChange={setSeverityFilter}
            options={[
              { label: 'Critical', value: 'CRITICAL' },
              { label: 'High', value: 'HIGH' },
              { label: 'Medium', value: 'MEDIUM' },
              { label: 'Low', value: 'LOW' },
              { label: 'Informational', value: 'INFORMATIONAL' }
            ]}
          />

          <FilterDropdown
            label="Status"
            value={statusFilter}
            onChange={setStatusFilter}
            options={[
              { label: 'Open', value: 'OPEN' },
              { label: 'In Review', value: 'IN_REVIEW' },
              { label: 'Confirmed', value: 'CONFIRMED' },
              { label: 'Resolved', value: 'RESOLVED' },
              { label: 'False Positive', value: 'FALSE_POSITIVE' }
            ]}
          />

          <FilterDropdown
            label="Category"
            value={categoryFilter}
            onChange={setCategoryFilter}
            options={categories.map((c) => ({ label: c, value: c }))}
          />

          {/* Sort Selector */}
          <div className="flex items-center rounded-lg border border-slate-800 bg-slate-900/80 p-1 text-xs text-slate-400">
            <ArrowUpDown className="h-3.5 w-3.5 ml-1.5 mr-1 text-slate-500" />
            <select
              value={sortBy}
              onChange={(e) => setSortBy(e.target.value as any)}
              className="bg-transparent text-slate-300 text-xs focus:outline-none cursor-pointer pr-1"
            >
              <option value="severity" className="bg-slate-900">Sort: Severity</option>
              <option value="cvss" className="bg-slate-900">Sort: CVSS</option>
              <option value="date" className="bg-slate-900">Sort: Date</option>
              <option value="name" className="bg-slate-900">Sort: Name</option>
            </select>
          </div>
        </div>
      </div>

      {/* Main Vulnerability Table */}
      <DataTable
        columns={columns}
        data={filteredAndSorted}
        keyExtractor={(v) => v.id}
        onRowClick={(v) => setSelectedVuln(v)}
        emptyTitle="No Vulnerabilities Matching Filter"
        emptyDescription="Try clearing active search or severity filters to view additional security findings."
      />

      {/* Comprehensive Vulnerability Detail Modal */}
      {selectedVuln && (
        <Modal
          isOpen={!!selectedVuln}
          onClose={() => setSelectedVuln(null)}
          title={selectedVuln.name}
          subtitle={`${selectedVuln.cwe} • CVSS ${selectedVuln.cvssScore} • Target: ${selectedVuln.targetName}`}
          maxWidth="2xl"
        >
          <div className="space-y-4 max-h-[75vh] overflow-y-auto pr-1">
            {/* Top Bar Badges & Quick AI Action */}
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl bg-slate-950 p-3 border border-slate-800">
              <div className="flex items-center gap-2">
                <SeverityBadge severity={selectedVuln.severity} />
                <StatusBadge status={selectedVuln.status} />
                <StatusBadge status={selectedVuln.reproducibilityStatus} />
                <StatusBadge status={selectedVuln.validationStatus} />
              </div>

              <button
                type="button"
                onClick={() => {
                  const targetVuln = selectedVuln;
                  setSelectedVuln(null);
                  navigate(`/ai-analysis?vulnId=${targetVuln.id}`);
                }}
                className="flex items-center gap-1.5 rounded-lg border border-purple-500/40 bg-purple-500/15 px-3 py-1.5 text-xs font-semibold text-purple-300 hover:bg-purple-500/25 transition-all shadow-glow-purple"
              >
                <Bot className="h-4 w-4 text-purple-400" />
                Analyze with Sentinel AI
              </button>
            </div>

            {/* Affected Component & URL */}
            <div className="rounded-lg bg-slate-950/70 p-3.5 border border-slate-800/80 text-xs">
              <span className="text-slate-500 uppercase tracking-wider text-[10px] font-semibold block mb-1">
                Affected Target Component & Path
              </span>
              <div className="flex items-center justify-between font-mono text-slate-200">
                <span className="truncate">{selectedVuln.urlPath}</span>
                <button
                  type="button"
                  onClick={() => {
                    navigator.clipboard.writeText(selectedVuln.urlPath);
                    showToast('info', 'Copied to Clipboard', 'Endpoint URL copied.');
                  }}
                  className="text-slate-400 hover:text-white p-1"
                  title="Copy URL"
                >
                  <Copy className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>

            {/* Description & Technical Risk */}
            <div className="space-y-3">
              <div>
                <h4 className="text-xs font-bold uppercase tracking-wider text-slate-400 mb-1">
                  Vulnerability Description
                </h4>
                <p className="text-xs text-slate-300 leading-relaxed rounded-lg bg-slate-950/40 p-3 border border-slate-800/60">
                  {selectedVuln.description}
                </p>
              </div>

              <div>
                <h4 className="text-xs font-bold uppercase tracking-wider text-rose-400/90 mb-1">
                  Risk & Security Impact Explanation
                </h4>
                <p className="text-xs text-slate-300 leading-relaxed rounded-lg bg-rose-950/10 p-3 border border-rose-900/30">
                  {selectedVuln.riskExplanation}
                </p>
              </div>
            </div>

            {/* Reproduction Steps */}
            <div>
              <h4 className="text-xs font-bold uppercase tracking-wider text-slate-400 mb-1">
                Reproducible Proof-of-Concept Steps
              </h4>
              <div className="rounded-lg bg-slate-950 p-3 border border-slate-800 space-y-2">
                {selectedVuln.reproductionSteps && selectedVuln.reproductionSteps.length > 0 ? (
                  selectedVuln.reproductionSteps.map((step, idx) => (
                    <div key={idx} className="flex items-start gap-2.5 text-xs text-slate-300">
                      <span className="flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-slate-800 font-mono text-[10px] font-bold text-blue-400 border border-slate-700">
                        {idx + 1}
                      </span>
                      <span className="font-mono pt-0.5 leading-relaxed">{step}</span>
                    </div>
                  ))
                ) : (
                  <span className="text-xs text-slate-500">No reproduction steps recorded.</span>
                )}
              </div>
            </div>

            {/* Recommended Remediation */}
            <div>
              <h4 className="text-xs font-bold uppercase tracking-wider text-emerald-400/90 mb-1">
                Recommended Remediation & Fix Guidance
              </h4>
              <div className="rounded-lg bg-emerald-950/15 p-3.5 border border-emerald-900/30 text-xs text-slate-200 leading-relaxed">
                {selectedVuln.recommendedRemediation}
              </div>
            </div>

            {/* Status Management Bar */}
            <div className="rounded-xl bg-slate-950 p-3.5 border border-slate-800 space-y-3">
              <span className="text-xs font-bold uppercase tracking-wider text-white block">
                Triage & Lifecycle Controls
              </span>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5 text-xs">
                <div>
                  <label className="text-[11px] text-slate-400 block mb-1">Vulnerability Status</label>
                  <select
                    value={selectedVuln.status}
                    onChange={(e) => {
                      const newStatus = e.target.value as VulnerabilityStatus;
                      updateVulnStatus(selectedVuln.id, newStatus);
                      setSelectedVuln({ ...selectedVuln, status: newStatus });
                    }}
                    className="w-full rounded bg-slate-900 border border-slate-700 p-1.5 text-xs text-white"
                  >
                    <option value="open">Open</option>
                    <option value="in_review">In Review</option>
                    <option value="confirmed">Confirmed</option>
                    <option value="resolved">Resolved</option>
                    <option value="false_positive">False Positive</option>
                  </select>
                </div>

                <div>
                  <label className="text-[11px] text-slate-400 block mb-1">Reproducibility</label>
                  <select
                    value={selectedVuln.reproducibilityStatus}
                    onChange={(e) => {
                      const newRep = e.target.value as ReproducibilityStatus;
                      updateVulnReproducibility(selectedVuln.id, newRep);
                      setSelectedVuln({ ...selectedVuln, reproducibilityStatus: newRep });
                    }}
                    className="w-full rounded bg-slate-900 border border-slate-700 p-1.5 text-xs text-white"
                  >
                    <option value="reproducible">Reproducible</option>
                    <option value="not_reproducible">Not Reproducible</option>
                    <option value="needs_retest">Needs Retest</option>
                    <option value="untested">Untested</option>
                  </select>
                </div>

                <div>
                  <label className="text-[11px] text-slate-400 block mb-1">Validation Status</label>
                  <select
                    value={selectedVuln.validationStatus}
                    onChange={(e) => {
                      const newVal = e.target.value as ValidationStatus;
                      updateVulnValidation(selectedVuln.id, newVal);
                      setSelectedVuln({ ...selectedVuln, validationStatus: newVal });
                    }}
                    className="w-full rounded bg-slate-900 border border-slate-700 p-1.5 text-xs text-white"
                  >
                    <option value="validated">Validated</option>
                    <option value="pending_validation">Pending Validation</option>
                    <option value="rejected">Rejected</option>
                  </select>
                </div>
              </div>
            </div>

            {/* Bottom Actions */}
            <div className="flex items-center justify-between pt-3 border-t border-slate-800">
              <button
                type="button"
                onClick={() => {
                  const target = selectedVuln;
                  setSelectedVuln(null);
                  setVulnToDelete(target);
                }}
                className="flex items-center gap-1.5 text-xs text-rose-400 hover:text-rose-300"
              >
                <Trash2 className="h-3.5 w-3.5" />
                Delete Finding
              </button>

              <button
                type="button"
                onClick={() => setSelectedVuln(null)}
                className="rounded-lg bg-slate-800 px-4 py-2 text-xs font-semibold text-white hover:bg-slate-700"
              >
                Done
              </button>
            </div>
          </div>
        </Modal>
      )}

      {/* Add Manual Finding Modal */}
      <Modal
        isOpen={isAddModalOpen}
        onClose={() => setIsAddModalOpen(false)}
        title="Record Manual Security Finding"
        subtitle="Document a vulnerability discovered during exploratory penetration testing."
        maxWidth="xl"
      >
        <form onSubmit={handleCreateFinding} className="space-y-3.5 max-h-[70vh] overflow-y-auto pr-1">
          <div>
            <label className="block text-xs font-semibold text-slate-300 uppercase tracking-wider mb-1">
              Vulnerability Name *
            </label>
            <input
              type="text"
              required
              value={formName}
              onChange={(e) => setFormName(e.target.value)}
              placeholder="e.g. Broken Object Level Authorization on Order History"
              className="w-full rounded-lg bg-slate-950 border border-slate-800 p-2 text-xs text-white focus:border-blue-500 focus:outline-none"
            />
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div>
              <label className="block text-xs font-semibold text-slate-300 uppercase tracking-wider mb-1">
                Target Application *
              </label>
              <select
                value={formTargetId}
                onChange={(e) => setFormTargetId(e.target.value)}
                className="w-full rounded-lg bg-slate-950 border border-slate-800 p-2 text-xs text-white focus:border-blue-500 focus:outline-none"
              >
                {targets.map((t) => (
                  <option key={t.id} value={t.id}>
                    {t.name}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label className="block text-xs font-semibold text-slate-300 uppercase tracking-wider mb-1">
                Severity
              </label>
              <select
                value={formSeverity}
                onChange={(e) => setFormSeverity(e.target.value as Severity)}
                className="w-full rounded-lg bg-slate-950 border border-slate-800 p-2 text-xs text-white focus:border-blue-500 focus:outline-none"
              >
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
                <option value="informational">Informational</option>
              </select>
            </div>

            <div>
              <label className="block text-xs font-semibold text-slate-300 uppercase tracking-wider mb-1">
                CVSS v3.1 Score (0 - 10)
              </label>
              <input
                type="number"
                step="0.1"
                min="0"
                max="10"
                value={formCvss}
                onChange={(e) => setFormCvss(Number(e.target.value))}
                className="w-full rounded-lg bg-slate-950 border border-slate-800 p-2 text-xs text-white focus:border-blue-500 focus:outline-none"
              />
            </div>
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="block text-xs font-semibold text-slate-300 uppercase tracking-wider mb-1">
                Category & CWE Name
              </label>
              <input
                type="text"
                value={formCategory}
                onChange={(e) => setFormCategory(e.target.value)}
                placeholder="CWE-79: Cross-Site Scripting"
                className="w-full rounded-lg bg-slate-950 border border-slate-800 p-2 text-xs text-white focus:border-blue-500 focus:outline-none"
              />
            </div>

            <div>
              <label className="block text-xs font-semibold text-slate-300 uppercase tracking-wider mb-1">
                CWE Identifier
              </label>
              <input
                type="text"
                value={formCwe}
                onChange={(e) => setFormCwe(e.target.value)}
                placeholder="CWE-79"
                className="w-full rounded-lg bg-slate-950 border border-slate-800 p-2 text-xs text-white focus:border-blue-500 focus:outline-none font-mono"
              />
            </div>
          </div>

          <div>
            <label className="block text-xs font-semibold text-slate-300 uppercase tracking-wider mb-1">
              Affected Component / Path
            </label>
            <input
              type="text"
              value={formComponent}
              onChange={(e) => setFormComponent(e.target.value)}
              placeholder="/api/v1/users/profile"
              className="w-full rounded-lg bg-slate-950 border border-slate-800 p-2 text-xs font-mono text-white focus:border-blue-500 focus:outline-none"
            />
          </div>

          <div>
            <label className="block text-xs font-semibold text-slate-300 uppercase tracking-wider mb-1">
              Description
            </label>
            <textarea
              rows={2}
              value={formDescription}
              onChange={(e) => setFormDescription(e.target.value)}
              placeholder="Explain the technical flaw and affected input fields..."
              className="w-full rounded-lg bg-slate-950 border border-slate-800 p-2 text-xs text-white focus:border-blue-500 focus:outline-none"
            />
          </div>

          <div>
            <label className="block text-xs font-semibold text-slate-300 uppercase tracking-wider mb-1">
              Risk Explanation & Potential Impact
            </label>
            <textarea
              rows={2}
              value={formRisk}
              onChange={(e) => setFormRisk(e.target.value)}
              placeholder="Detail the threat scenario, privilege escalation, or data exfiltration..."
              className="w-full rounded-lg bg-slate-950 border border-slate-800 p-2 text-xs text-white focus:border-blue-500 focus:outline-none"
            />
          </div>

          <div>
            <label className="block text-xs font-semibold text-slate-300 uppercase tracking-wider mb-1">
              Reproduction Steps (one per line)
            </label>
            <textarea
              rows={3}
              value={formSteps}
              onChange={(e) => setFormSteps(e.target.value)}
              placeholder="1. Navigate to endpoint&#10;2. Submit payload&#10;3. Observe response"
              className="w-full rounded-lg bg-slate-950 border border-slate-800 p-2 font-mono text-xs text-white focus:border-blue-500 focus:outline-none"
            />
          </div>

          <div>
            <label className="block text-xs font-semibold text-slate-300 uppercase tracking-wider mb-1">
              Recommended Remediation
            </label>
            <textarea
              rows={2}
              value={formRemediation}
              onChange={(e) => setFormRemediation(e.target.value)}
              placeholder="Provide architectural or configuration remediation guidance..."
              className="w-full rounded-lg bg-slate-950 border border-slate-800 p-2 text-xs text-white focus:border-blue-500 focus:outline-none"
            />
          </div>

          <div className="flex justify-end gap-3 pt-3 border-t border-slate-800">
            <button
              type="button"
              onClick={() => setIsAddModalOpen(false)}
              className="rounded-lg px-4 py-2 text-xs font-medium text-slate-400 hover:bg-slate-800 hover:text-white"
            >
              Cancel
            </button>
            <button
              type="submit"
              className="rounded-lg bg-blue-600 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-500 shadow-glow-sm"
            >
              Record Finding
            </button>
          </div>
        </form>
      </Modal>

      {/* Delete Confirmation */}
      {vulnToDelete && (
        <ConfirmationDialog
          isOpen={!!vulnToDelete}
          onClose={() => setVulnToDelete(null)}
          onConfirm={() => deleteVulnerability(vulnToDelete.id)}
          title="Delete Vulnerability Record"
          description={`Are you sure you want to permanently remove "${vulnToDelete.name}" from the vulnerability registry?`}
          confirmText="Delete Vulnerability"
          isDestructive={true}
        />
      )}
    </div>
  );
};
