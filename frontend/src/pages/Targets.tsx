import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Target,
  Plus,
  Globe,
  Shield,
  ShieldCheck,
  ShieldAlert,
  Edit2,
  Trash2,
  Radar,
  ExternalLink,
  Calendar,
  Layers,
  AlertTriangle,
  CheckCircle,
  FileText
} from 'lucide-react';
import { useApp } from '../context/AppContext';
import { Target as TargetType, EnvironmentType, AuthorizationStatus } from '../types';
import { SearchBar } from '../components/common/SearchBar';
import { FilterDropdown } from '../components/common/FilterDropdown';
import { StatusBadge } from '../components/common/StatusBadge';
import { Modal } from '../components/common/Modal';
import { ConfirmationDialog } from '../components/common/ConfirmationDialog';

export const Targets: React.FC = () => {
  const navigate = useNavigate();
  const { targets, addTarget, updateTarget, deleteTarget, toggleAuthorization } = useApp();

  const [searchTerm, setSearchTerm] = useState('');
  const [environmentFilter, setEnvironmentFilter] = useState('ALL');
  const [authFilter, setAuthFilter] = useState('ALL');

  // Modal states
  const [isCreateModalOpen, setIsCreateModalOpen] = useState(false);
  const [editingTarget, setEditingTarget] = useState<TargetType | null>(null);
  const [selectedTargetForScan, setSelectedTargetForScan] = useState<TargetType | null>(null);
  const [targetToDelete, setTargetToDelete] = useState<TargetType | null>(null);
  const [selectedTargetDetail, setSelectedTargetDetail] = useState<TargetType | null>(null);

  // Form State
  const [formData, setFormData] = useState({
    name: '',
    url: '',
    environment: 'production' as EnvironmentType,
    description: '',
    authorizationStatus: 'authorized' as AuthorizationStatus,
    authorizedBy: 'Marcus Vance (CISO Office)',
    tags: 'FinTech, Core-Web'
  });

  const handleOpenCreate = () => {
    setFormData({
      name: '',
      url: 'https://',
      environment: 'production',
      description: '',
      authorizationStatus: 'authorized',
      authorizedBy: 'CISO Office Authorization',
      tags: 'Web-App, Staging'
    });
    setEditingTarget(null);
    setIsCreateModalOpen(true);
  };

  const handleOpenEdit = (target: TargetType, e: React.MouseEvent) => {
    e.stopPropagation();
    setEditingTarget(target);
    setFormData({
      name: target.name,
      url: target.url,
      environment: target.environment,
      description: target.description,
      authorizationStatus: target.authorizationStatus,
      authorizedBy: target.authorizedBy,
      tags: target.tags.join(', ')
    });
    setIsCreateModalOpen(true);
  };

  const handleSubmitForm = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!formData.name || !formData.url) return;

    const tagsArray = formData.tags
      .split(',')
      .map((t) => t.trim())
      .filter(Boolean);

    if (editingTarget) {
      await updateTarget(editingTarget.id, {
        name: formData.name,
        url: formData.url,
        environment: formData.environment,
        description: formData.description,
        authorizationStatus: formData.authorizationStatus,
        authorizedBy: formData.authorizedBy,
        tags: tagsArray
      });
    } else {
      await addTarget({
        name: formData.name,
        url: formData.url,
        environment: formData.environment,
        description: formData.description,
        authorizationStatus: formData.authorizationStatus,
        authorizedBy: formData.authorizedBy,
        authorizationDate: new Date().toISOString().split('T')[0],
        tags: tagsArray
      });
    }

    setIsCreateModalOpen(false);
  };

  // Filtered targets
  const filteredTargets = targets.filter((target) => {
    const matchesSearch =
      target.name.toLowerCase().includes(searchTerm.toLowerCase()) ||
      target.url.toLowerCase().includes(searchTerm.toLowerCase()) ||
      target.description.toLowerCase().includes(searchTerm.toLowerCase());

    const matchesEnv = environmentFilter === 'ALL' || target.environment === environmentFilter;
    const matchesAuth = authFilter === 'ALL' || target.authorizationStatus === authFilter;

    return matchesSearch && matchesEnv && matchesAuth;
  });

  return (
    <div className="space-y-6">
      {/* Header bar */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold text-white tracking-wide">Target Applications</h2>
          <p className="text-xs text-slate-400 mt-1">
            Register, configure authorization scopes, and monitor assessment statuses.
          </p>
        </div>

        <button
          onClick={handleOpenCreate}
          className="flex items-center gap-2 rounded-xl bg-blue-600 px-4 py-2 text-xs sm:text-sm font-semibold text-white shadow-glow-sm hover:bg-blue-500 transition-all self-start sm:self-auto"
        >
          <Plus className="h-4 w-4" />
          Add Target Application
        </button>
      </div>

      {/* Filter and Search Bar */}
      <div className="flex flex-col sm:flex-row items-stretch sm:items-center justify-between gap-3 glass-card rounded-xl border border-slate-800 p-3">
        <SearchBar
          value={searchTerm}
          onChange={setSearchTerm}
          placeholder="Filter by name, URL or description..."
          className="flex-1"
        />

        <div className="flex items-center gap-2">
          <FilterDropdown
            label="Environment"
            value={environmentFilter}
            onChange={setEnvironmentFilter}
            options={[
              { label: 'Production', value: 'production' },
              { label: 'Staging', value: 'staging' },
              { label: 'Development', value: 'development' }
            ]}
          />

          <FilterDropdown
            label="Authorization"
            value={authFilter}
            onChange={setAuthFilter}
            options={[
              { label: 'Authorized', value: 'authorized' },
              { label: 'Pending Review', value: 'pending' },
              { label: 'Unauthorized', value: 'unauthorized' }
            ]}
          />
        </div>
      </div>

      {/* Targets Cards Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-5">
        {filteredTargets.map((target) => (
          <div
            key={target.id}
            onClick={() => setSelectedTargetDetail(target)}
            className="group glass-card rounded-xl border border-slate-800 p-5 hover:border-blue-500/30 hover:shadow-glow-sm transition-all cursor-pointer flex flex-col justify-between"
          >
            <div>
              {/* Header: Environment & Actions */}
              <div className="flex items-start justify-between gap-2">
                <div className="flex items-center gap-2">
                  <span
                    className={`rounded-md px-2 py-0.5 text-[10px] font-bold uppercase tracking-wider ${
                      target.environment === 'production'
                        ? 'bg-rose-500/10 text-rose-400 border border-rose-500/20'
                        : target.environment === 'staging'
                        ? 'bg-blue-500/10 text-blue-400 border border-blue-500/20'
                        : 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/20'
                    }`}
                  >
                    {target.environment}
                  </span>
                  <StatusBadge status={target.authorizationStatus} size="sm" />
                </div>

                <div className="flex items-center gap-1 opacity-80 group-hover:opacity-100 transition-opacity">
                  <button
                    onClick={(e) => handleOpenEdit(target, e)}
                    className="rounded p-1 text-slate-400 hover:text-white hover:bg-slate-800 transition-colors"
                    title="Edit Target"
                  >
                    <Edit2 className="h-3.5 w-3.5" />
                  </button>
                  <button
                    onClick={(e) => {
                      e.stopPropagation();
                      setTargetToDelete(target);
                    }}
                    className="rounded p-1 text-slate-400 hover:text-rose-400 hover:bg-slate-800 transition-colors"
                    title="Delete Target"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>

              {/* Title & URL */}
              <h3 className="mt-3 text-base font-bold text-white group-hover:text-blue-400 transition-colors truncate">
                {target.name}
              </h3>
              <a
                href={target.url}
                target="_blank"
                rel="noreferrer"
                onClick={(e) => e.stopPropagation()}
                className="mt-1 flex items-center gap-1.5 text-xs text-slate-400 hover:text-blue-300 font-mono truncate"
              >
                <Globe className="h-3 w-3 shrink-0 text-slate-500" />
                <span className="truncate">{target.url}</span>
                <ExternalLink className="h-2.5 w-2.5 shrink-0 text-slate-600" />
              </a>

              {/* Description */}
              <p className="mt-2.5 text-xs text-slate-300 line-clamp-2 leading-relaxed">
                {target.description}
              </p>

              {/* Tags */}
              <div className="mt-3 flex flex-wrap gap-1.5">
                {target.tags.map((tag) => (
                  <span
                    key={tag}
                    className="rounded bg-slate-800/80 px-2 py-0.5 text-[10px] font-medium text-slate-400 border border-slate-700/50"
                  >
                    #{tag}
                  </span>
                ))}
              </div>
            </div>

            {/* Bottom Meta & Launch Scan Action */}
            <div className="mt-5 pt-3.5 border-t border-slate-800/80 flex items-center justify-between">
              <div className="flex flex-col">
                <span className="text-[10px] uppercase font-semibold text-slate-500">Last Scanned</span>
                <span className="text-[11px] text-slate-300 font-medium">
                  {target.lastScanDate ? target.lastScanDate : 'Never'}
                </span>
              </div>

              <button
                onClick={(e) => {
                  e.stopPropagation();
                  setSelectedTargetForScan(target);
                }}
                className={`flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold transition-all ${
                  target.authorizationStatus === 'authorized'
                    ? 'bg-blue-600/20 text-blue-300 border border-blue-500/30 hover:bg-blue-600 hover:text-white shadow-glow-sm'
                    : 'bg-amber-500/10 text-amber-300 border border-amber-500/30 hover:bg-amber-500 hover:text-slate-950'
                }`}
              >
                <Radar className="h-3.5 w-3.5" />
                Assess
              </button>
            </div>
          </div>
        ))}
      </div>

      {filteredTargets.length === 0 && (
        <div className="glass-card rounded-xl border border-dashed border-slate-800 p-12 text-center">
          <Globe className="h-10 w-10 text-slate-600 mx-auto mb-3" />
          <h3 className="text-sm font-semibold text-white">No Target Applications Found</h3>
          <p className="text-xs text-slate-400 mt-1 max-w-sm mx-auto">
            Try adjusting your search criteria or register a new web application target.
          </p>
          <button
            onClick={handleOpenCreate}
            className="mt-4 rounded-lg bg-blue-600 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-500"
          >
            Add New Target
          </button>
        </div>
      )}

      {/* Modal: Create / Edit Target */}
      <Modal
        isOpen={isCreateModalOpen}
        onClose={() => setIsCreateModalOpen(false)}
        title={editingTarget ? 'Edit Target Application' : 'Register Target Application'}
        subtitle="Specify assessment scope and authorization boundaries."
        maxWidth="lg"
      >
        <form onSubmit={handleSubmitForm} className="space-y-4">
          <div>
            <label className="block text-xs font-semibold text-slate-300 uppercase tracking-wider mb-1">
              Application Name *
            </label>
            <input
              type="text"
              required
              value={formData.name}
              onChange={(e) => setFormData({ ...formData, name: e.target.value })}
              placeholder="e.g. Apex Financial Portal"
              className="w-full rounded-lg bg-slate-950 border border-slate-800 p-2.5 text-xs text-white placeholder-slate-500 focus:border-blue-500 focus:outline-none focus:ring-1 focus:ring-blue-500"
            />
          </div>

          <div>
            <label className="block text-xs font-semibold text-slate-300 uppercase tracking-wider mb-1">
              Target URL / FQDN *
            </label>
            <input
              type="url"
              required
              value={formData.url}
              onChange={(e) => setFormData({ ...formData, url: e.target.value })}
              placeholder="https://app.example.com"
              className="w-full rounded-lg bg-slate-950 border border-slate-800 p-2.5 text-xs text-white placeholder-slate-500 focus:border-blue-500 focus:outline-none focus:ring-1 focus:ring-blue-500 font-mono"
            />
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="block text-xs font-semibold text-slate-300 uppercase tracking-wider mb-1">
                Environment
              </label>
              <select
                value={formData.environment}
                onChange={(e) => setFormData({ ...formData, environment: e.target.value as EnvironmentType })}
                className="w-full rounded-lg bg-slate-950 border border-slate-800 p-2.5 text-xs text-white focus:border-blue-500 focus:outline-none"
              >
                <option value="production">Production</option>
                <option value="staging">Staging</option>
                <option value="development">Development</option>
              </select>
            </div>

            <div>
              <label className="block text-xs font-semibold text-slate-300 uppercase tracking-wider mb-1">
                Authorization Status
              </label>
              <select
                value={formData.authorizationStatus}
                onChange={(e) =>
                  setFormData({ ...formData, authorizationStatus: e.target.value as AuthorizationStatus })
                }
                className="w-full rounded-lg bg-slate-950 border border-slate-800 p-2.5 text-xs text-white focus:border-blue-500 focus:outline-none"
              >
                <option value="authorized">Authorized</option>
                <option value="pending">Pending Review</option>
                <option value="unauthorized">Unauthorized</option>
              </select>
            </div>
          </div>

          <div>
            <label className="block text-xs font-semibold text-slate-300 uppercase tracking-wider mb-1">
              Authorized By (Sign-off Authority)
            </label>
            <input
              type="text"
              value={formData.authorizedBy}
              onChange={(e) => setFormData({ ...formData, authorizedBy: e.target.value })}
              placeholder="e.g. Chief Information Security Officer (CISO Office)"
              className="w-full rounded-lg bg-slate-950 border border-slate-800 p-2.5 text-xs text-white placeholder-slate-500 focus:border-blue-500 focus:outline-none"
            />
          </div>

          <div>
            <label className="block text-xs font-semibold text-slate-300 uppercase tracking-wider mb-1">
              Scope Description
            </label>
            <textarea
              rows={2}
              value={formData.description}
              onChange={(e) => setFormData({ ...formData, description: e.target.value })}
              placeholder="Describe application architecture, compliance boundaries, and assessment scope..."
              className="w-full rounded-lg bg-slate-950 border border-slate-800 p-2.5 text-xs text-white placeholder-slate-500 focus:border-blue-500 focus:outline-none"
            />
          </div>

          <div>
            <label className="block text-xs font-semibold text-slate-300 uppercase tracking-wider mb-1">
              Tags (comma separated)
            </label>
            <input
              type="text"
              value={formData.tags}
              onChange={(e) => setFormData({ ...formData, tags: e.target.value })}
              placeholder="FinTech, PCI-DSS, GraphQL"
              className="w-full rounded-lg bg-slate-950 border border-slate-800 p-2.5 text-xs text-white placeholder-slate-500 focus:border-blue-500 focus:outline-none"
            />
          </div>

          <div className="flex justify-end gap-3 pt-3 border-t border-slate-800">
            <button
              type="button"
              onClick={() => setIsCreateModalOpen(false)}
              className="rounded-lg px-4 py-2 text-xs font-medium text-slate-400 hover:bg-slate-800 hover:text-white"
            >
              Cancel
            </button>
            <button
              type="submit"
              className="rounded-lg bg-blue-600 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-500 shadow-glow-sm"
            >
              {editingTarget ? 'Save Changes' : 'Register Target'}
            </button>
          </div>
        </form>
      </Modal>

      {/* Target Detail Modal */}
      {selectedTargetDetail && (
        <Modal
          isOpen={!!selectedTargetDetail}
          onClose={() => setSelectedTargetDetail(null)}
          title={selectedTargetDetail.name}
          subtitle={`Target Reference: ${selectedTargetDetail.id}`}
          maxWidth="lg"
        >
          <div className="space-y-4">
            <div className="grid grid-cols-2 gap-3 text-xs">
              <div className="rounded-lg bg-slate-950 p-3 border border-slate-800">
                <span className="text-slate-500 text-[11px] block">Target Endpoint</span>
                <span className="font-mono text-white text-xs mt-0.5 block truncate">
                  {selectedTargetDetail.url}
                </span>
              </div>
              <div className="rounded-lg bg-slate-950 p-3 border border-slate-800">
                <span className="text-slate-500 text-[11px] block">Environment Tier</span>
                <span className="font-semibold text-white capitalize mt-0.5 block">
                  {selectedTargetDetail.environment}
                </span>
              </div>
              <div className="rounded-lg bg-slate-950 p-3 border border-slate-800">
                <span className="text-slate-500 text-[11px] block">Authorization Status</span>
                <div className="mt-1">
                  <StatusBadge status={selectedTargetDetail.authorizationStatus} size="sm" />
                </div>
              </div>
              <div className="rounded-lg bg-slate-950 p-3 border border-slate-800">
                <span className="text-slate-500 text-[11px] block">Authorized By</span>
                <span className="text-white text-xs mt-0.5 block">
                  {selectedTargetDetail.authorizedBy}
                </span>
              </div>
            </div>

            <div className="rounded-lg bg-slate-950 p-3.5 border border-slate-800 text-xs">
              <span className="text-slate-400 font-semibold uppercase text-[10px] block mb-1">
                Assessment Scope & Architecture
              </span>
              <p className="text-slate-300 leading-relaxed">{selectedTargetDetail.description}</p>
            </div>

            <div className="flex justify-between items-center pt-3 border-t border-slate-800">
              <button
                type="button"
                onClick={() => {
                  const target = selectedTargetDetail;
                  setSelectedTargetDetail(null);
                  toggleAuthorization(
                    target.id,
                    target.authorizationStatus !== 'authorized',
                    'Manual Security Toggle'
                  );
                }}
                className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs text-slate-300 hover:text-white"
              >
                Toggle Authorization
              </button>

              <button
                type="button"
                onClick={() => {
                  const t = selectedTargetDetail;
                  setSelectedTargetDetail(null);
                  setSelectedTargetForScan(t);
                }}
                className="rounded-lg bg-blue-600 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-500 shadow-glow-sm"
              >
                Proceed to Assessment
              </button>
            </div>
          </div>
        </Modal>
      )}

      {/* Mandatory Authorization Confirmation Dialog before scanning */}
      {selectedTargetForScan && (
        <ConfirmationDialog
          isOpen={!!selectedTargetForScan}
          onClose={() => setSelectedTargetForScan(null)}
          onConfirm={() => {
            const targetId = selectedTargetForScan.id;
            setSelectedTargetForScan(null);
            navigate(`/scanner?targetId=${targetId}`);
          }}
          title="Explicit Assessment Authorization Required"
          description={`You are about to launch a security assessment against "${selectedTargetForScan.name}" (${selectedTargetForScan.url}). Authorization signatory on file: ${selectedTargetForScan.authorizedBy}.`}
          confirmText="I Confirm Authorization & Proceed"
          cancelText="Cancel"
          isAuthorization={true}
        />
      )}

      {/* Delete Confirmation Dialog */}
      {targetToDelete && (
        <ConfirmationDialog
          isOpen={!!targetToDelete}
          onClose={() => setTargetToDelete(null)}
          onConfirm={() => deleteTarget(targetToDelete.id)}
          title="Delete Target Application"
          description={`Are you sure you want to delete "${targetToDelete.name}"? This will permanently remove its scope definition and associated findings.`}
          confirmText="Delete Target"
          isDestructive={true}
        />
      )}
    </div>
  );
};
