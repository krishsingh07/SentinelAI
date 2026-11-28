import React, { useState } from 'react';
import {
  FileCheck2,
  Upload,
  Plus,
  FileCode,
  Image as ImageIcon,
  FileText,
  Search,
  Filter,
  Eye,
  Trash2,
  Calendar,
  Layers,
  Copy,
  Download
} from 'lucide-react';
import { useApp } from '../context/AppContext';
import { Evidence, EvidenceType } from '../types';
import { evidenceService } from '../services/evidenceService';
import { SearchBar } from '../components/common/SearchBar';
import { FilterDropdown } from '../components/common/FilterDropdown';
import { Modal } from '../components/common/Modal';
import { ConfirmationDialog } from '../components/common/ConfirmationDialog';

export const EvidenceCenter: React.FC = () => {
  const { evidences, addEvidence, deleteEvidence, vulnerabilities, targets, showToast } = useApp();

  const [searchTerm, setSearchTerm] = useState('');
  const [typeFilter, setTypeFilter] = useState('ALL');
  const [targetFilter, setTargetFilter] = useState('ALL');

  // Modals
  const [isUploadModalOpen, setIsUploadModalOpen] = useState(false);
  const [inspectedEvidence, setInspectedEvidence] = useState<Evidence | null>(null);
  const [evidenceToDelete, setEvidenceToDelete] = useState<Evidence | null>(null);

  // Form State
  const [formTargetId, setFormTargetId] = useState('');
  const [formVulnId, setFormVulnId] = useState('');
  const [formType, setFormType] = useState<EvidenceType>('http_log');
  const [formTitle, setFormTitle] = useState('');
  const [formDescription, setFormDescription] = useState('');
  const [formContentPreview, setFormContentPreview] = useState('');
  const [uploadedFile, setUploadedFile] = useState<File | null>(null);
  const [isProcessingFile, setIsProcessingFile] = useState(false);

  const handleOpenUploadModal = () => {
    setFormTargetId(targets[0]?.id || '');
    setFormVulnId(vulnerabilities[0]?.id || '');
    setFormType('http_log');
    setFormTitle('');
    setFormDescription('');
    setFormContentPreview('');
    setUploadedFile(null);
    setIsUploadModalOpen(true);
  };

  const handleFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;

    setUploadedFile(file);
    if (!formTitle) setFormTitle(file.name);
    setIsProcessingFile(true);

    try {
      const processed = await evidenceService.processFileUpload(file);
      setFormType(processed.type);
      setFormContentPreview(processed.contentPreview);
      showToast('info', 'File Processed', `Loaded ${file.name} (${(file.size / 1024).toFixed(1)} KB)`);
    } catch (err: any) {
      showToast('error', 'File Read Error', err.message);
    } finally {
      setIsProcessingFile(false);
    }
  };

  const handleSubmitEvidence = async (e: React.FormEvent) => {
    e.preventDefault();
    const targetObj = targets.find((t) => t.id === formTargetId);
    const vulnObj = vulnerabilities.find((v) => v.id === formVulnId);

    if (!targetObj || !formTitle || !formContentPreview) {
      showToast('warning', 'Incomplete Form', 'Please complete title and content preview.');
      return;
    }

    await addEvidence({
      targetId: targetObj.id,
      targetName: targetObj.name,
      vulnerabilityId: vulnObj?.id,
      vulnerabilityName: vulnObj?.name,
      type: formType,
      title: formTitle,
      description: formDescription || 'Uploaded assessment artifact proof.',
      author: 'Security Assessor',
      contentPreview: formContentPreview,
      metadata: uploadedFile ? { fileName: uploadedFile.name, fileSize: uploadedFile.size } : undefined
    });

    setIsUploadModalOpen(false);
  };

  // Filtered evidence items
  const filteredEvidences = evidences.filter((ev) => {
    const matchesSearch =
      ev.title.toLowerCase().includes(searchTerm.toLowerCase()) ||
      ev.description.toLowerCase().includes(searchTerm.toLowerCase()) ||
      (ev.vulnerabilityName && ev.vulnerabilityName.toLowerCase().includes(searchTerm.toLowerCase())) ||
      ev.targetName.toLowerCase().includes(searchTerm.toLowerCase());

    const matchesType = typeFilter === 'ALL' || ev.type === typeFilter;
    const matchesTarget = targetFilter === 'ALL' || ev.targetId === targetFilter;

    return matchesSearch && matchesType && matchesTarget;
  });

  const getTypeIcon = (type: EvidenceType) => {
    switch (type) {
      case 'screenshot':
        return <ImageIcon className="h-4 w-4 text-purple-400" />;
      case 'reproduction_script':
        return <FileCode className="h-4 w-4 text-emerald-400" />;
      case 'http_log':
        return <FileText className="h-4 w-4 text-blue-400" />;
      case 'har_file':
        return <FileText className="h-4 w-4 text-amber-400" />;
      default:
        return <FileCheck2 className="h-4 w-4 text-slate-400" />;
    }
  };

  return (
    <div className="space-y-6">
      {/* Top Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold text-white tracking-wide">Evidence Center</h2>
          <p className="text-xs text-slate-400 mt-1">
            Store and verify reproducible proof-of-concepts, HTTP logs, reproduction scripts, and assessment notes.
          </p>
        </div>

        <button
          onClick={handleOpenUploadModal}
          className="flex items-center gap-2 rounded-xl bg-blue-600 px-4 py-2 text-xs sm:text-sm font-semibold text-white shadow-glow-sm hover:bg-blue-500 transition-all self-start sm:self-auto"
        >
          <Upload className="h-4 w-4" />
          Attach Evidence Artifact
        </button>
      </div>

      {/* Filter and Search Bar */}
      <div className="glass-card rounded-xl border border-slate-800 p-3 flex flex-col sm:flex-row items-stretch sm:items-center justify-between gap-3">
        <SearchBar
          value={searchTerm}
          onChange={setSearchTerm}
          placeholder="Search by evidence title, vulnerability or target..."
          className="flex-1"
        />

        <div className="flex items-center gap-2">
          <FilterDropdown
            label="Type"
            value={typeFilter}
            onChange={setTypeFilter}
            options={[
              { label: 'HTTP Log', value: 'http_log' },
              { label: 'Reproduction Script', value: 'reproduction_script' },
              { label: 'Assessment Note', value: 'assessment_note' },
              { label: 'Screenshot', value: 'screenshot' },
              { label: 'HAR File', value: 'har_file' }
            ]}
          />

          <FilterDropdown
            label="Target Scope"
            value={targetFilter}
            onChange={setTargetFilter}
            options={targets.map((t) => ({ label: t.name, value: t.id }))}
          />
        </div>
      </div>

      {/* Evidence Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-5">
        {filteredEvidences.map((ev) => (
          <div
            key={ev.id}
            onClick={() => setInspectedEvidence(ev)}
            className="group glass-card rounded-xl border border-slate-800 p-4 hover:border-blue-500/30 hover:shadow-glow-sm transition-all cursor-pointer flex flex-col justify-between"
          >
            <div>
              {/* Type & Date */}
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 rounded-md bg-slate-900 border border-slate-800 px-2 py-1 text-xs">
                  {getTypeIcon(ev.type)}
                  <span className="capitalize text-slate-300 text-[11px] font-medium">
                    {ev.type.replace('_', ' ')}
                  </span>
                </div>

                <div className="flex items-center gap-1">
                  <span className="text-[11px] text-slate-500 font-mono">{ev.timestamp.split(' ')[0]}</span>
                  <button
                    onClick={(e) => {
                      e.stopPropagation();
                      setEvidenceToDelete(ev);
                    }}
                    className="p-1 text-slate-500 hover:text-rose-400 opacity-60 group-hover:opacity-100 transition-opacity"
                    title="Delete evidence"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>

              {/* Title & Associated Vuln */}
              <h3 className="mt-3 text-sm font-bold text-white group-hover:text-blue-400 transition-colors line-clamp-1">
                {ev.title}
              </h3>
              {ev.vulnerabilityName && (
                <p className="mt-1 text-xs text-blue-300 font-medium truncate">
                  🔗 {ev.vulnerabilityName}
                </p>
              )}

              {/* Target */}
              <span className="text-[11px] text-slate-400 block mt-0.5 truncate">
                Target: {ev.targetName}
              </span>

              {/* Content Preview Box */}
              <div className="mt-3 rounded-lg bg-slate-950 p-3 font-mono text-[11px] text-slate-300 border border-slate-800/80 max-h-28 overflow-hidden relative">
                <pre className="whitespace-pre-wrap leading-tight">{ev.contentPreview}</pre>
                <div className="absolute inset-x-0 bottom-0 h-8 bg-gradient-to-t from-slate-950 to-transparent pointer-events-none" />
              </div>
            </div>

            {/* Bottom Footer */}
            <div className="mt-4 pt-3 border-t border-slate-800/80 flex items-center justify-between text-xs text-slate-400">
              <span className="text-[11px]">By: {ev.author}</span>
              <span className="text-blue-400 flex items-center gap-1 font-semibold group-hover:translate-x-0.5 transition-transform">
                Inspect <Eye className="h-3.5 w-3.5" />
              </span>
            </div>
          </div>
        ))}
      </div>

      {filteredEvidences.length === 0 && (
        <div className="glass-card rounded-xl border border-dashed border-slate-800 p-12 text-center">
          <FileCheck2 className="h-10 w-10 text-slate-600 mx-auto mb-3" />
          <h3 className="text-sm font-semibold text-white">No Evidence Artifacts Found</h3>
          <p className="text-xs text-slate-400 mt-1 max-w-sm mx-auto">
            Upload HTTP request logs, curl reproduction scripts, or screenshot proofs to support audit verification.
          </p>
          <button
            onClick={handleOpenUploadModal}
            className="mt-4 rounded-lg bg-blue-600 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-500"
          >
            Attach Evidence
          </button>
        </div>
      )}

      {/* Modal: Upload / Attach Evidence */}
      <Modal
        isOpen={isUploadModalOpen}
        onClose={() => setIsUploadModalOpen(false)}
        title="Attach Evidence Artifact"
        subtitle="Link reproducible test cases, HTTP logs, or screenshots to assessment findings."
        maxWidth="lg"
      >
        <form onSubmit={handleSubmitEvidence} className="space-y-4">
          <div className="grid grid-cols-2 gap-3">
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
                Associated Finding
              </label>
              <select
                value={formVulnId}
                onChange={(e) => setFormVulnId(e.target.value)}
                className="w-full rounded-lg bg-slate-950 border border-slate-800 p-2 text-xs text-white focus:border-blue-500 focus:outline-none"
              >
                <option value="">-- General Assessment Artifact --</option>
                {vulnerabilities.map((v) => (
                  <option key={v.id} value={v.id}>
                    [{v.severity.toUpperCase()}] {v.name}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="block text-xs font-semibold text-slate-300 uppercase tracking-wider mb-1">
                Artifact Type
              </label>
              <select
                value={formType}
                onChange={(e) => setFormType(e.target.value as EvidenceType)}
                className="w-full rounded-lg bg-slate-950 border border-slate-800 p-2 text-xs text-white focus:border-blue-500 focus:outline-none"
              >
                <option value="http_log">HTTP Request / Response Log</option>
                <option value="reproduction_script">Reproduction Script (curl, bash, py)</option>
                <option value="assessment_note">Assessment Note / Audit Sink</option>
                <option value="screenshot">Screenshot Evidence</option>
                <option value="har_file">HAR Network Archive</option>
              </select>
            </div>

            <div>
              <label className="block text-xs font-semibold text-slate-300 uppercase tracking-wider mb-1">
                Artifact Title *
              </label>
              <input
                type="text"
                required
                value={formTitle}
                onChange={(e) => setFormTitle(e.target.value)}
                placeholder="e.g. Blind SQLi Sleep Latency HTTP Log"
                className="w-full rounded-lg bg-slate-950 border border-slate-800 p-2 text-xs text-white focus:border-blue-500 focus:outline-none"
              />
            </div>
          </div>

          {/* File Upload Box */}
          <div>
            <label className="block text-xs font-semibold text-slate-300 uppercase tracking-wider mb-1">
              File Upload (Logs, Scripts, Notes, Images)
            </label>
            <div className="relative rounded-xl border border-dashed border-slate-700 bg-slate-950/60 p-4 text-center hover:border-blue-500/50 transition-colors">
              <Upload className="h-6 w-6 text-slate-500 mx-auto mb-1" />
              <p className="text-xs text-slate-300">
                {uploadedFile ? uploadedFile.name : 'Click to select or drop evidence file here'}
              </p>
              <span className="text-[10px] text-slate-500">Supports .txt, .log, .sh, .py, .png, .jpg, .har</span>
              <input
                type="file"
                onChange={handleFileChange}
                className="absolute inset-0 opacity-0 cursor-pointer"
              />
            </div>
          </div>

          {/* Content Preview / Raw Code Editor */}
          <div>
            <label className="block text-xs font-semibold text-slate-300 uppercase tracking-wider mb-1">
              Content Preview / Raw Payload *
            </label>
            <textarea
              rows={4}
              required
              value={formContentPreview}
              onChange={(e) => setFormContentPreview(e.target.value)}
              placeholder="Paste raw HTTP request/response headers, curl reproduction script, or payload description..."
              className="w-full rounded-lg bg-slate-950 border border-slate-800 p-2.5 font-mono text-xs text-white focus:border-blue-500 focus:outline-none"
            />
          </div>

          <div className="flex justify-end gap-3 pt-3 border-t border-slate-800">
            <button
              type="button"
              onClick={() => setIsUploadModalOpen(false)}
              className="rounded-lg px-4 py-2 text-xs font-medium text-slate-400 hover:bg-slate-800 hover:text-white"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={isProcessingFile}
              className="rounded-lg bg-blue-600 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-500 shadow-glow-sm"
            >
              Attach Artifact
            </button>
          </div>
        </form>
      </Modal>

      {/* Inspect Evidence Modal */}
      {inspectedEvidence && (
        <Modal
          isOpen={!!inspectedEvidence}
          onClose={() => setInspectedEvidence(null)}
          title={inspectedEvidence.title}
          subtitle={`${inspectedEvidence.type.toUpperCase()} • ${inspectedEvidence.targetName} • Attached: ${inspectedEvidence.timestamp}`}
          maxWidth="2xl"
        >
          <div className="space-y-4">
            {inspectedEvidence.vulnerabilityName && (
              <div className="rounded-lg bg-blue-950/20 border border-blue-900/30 p-3 text-xs text-blue-300">
                <span className="font-semibold block mb-0.5">Associated Vulnerability:</span>
                {inspectedEvidence.vulnerabilityName}
              </div>
            )}

            <p className="text-xs text-slate-300">{inspectedEvidence.description}</p>

            {/* If screenshot and data url present */}
            {inspectedEvidence.type === 'screenshot' && inspectedEvidence.fileUrl ? (
              <div className="rounded-xl border border-slate-800 bg-slate-950 p-2 overflow-hidden flex justify-center">
                <img
                  src={inspectedEvidence.fileUrl}
                  alt={inspectedEvidence.title}
                  className="max-h-96 object-contain rounded"
                />
              </div>
            ) : (
              <div className="relative rounded-xl border border-slate-800 bg-sentinel-darkest p-4 font-mono text-xs text-slate-200 overflow-x-auto max-h-96">
                <button
                  type="button"
                  onClick={() => {
                    navigator.clipboard.writeText(inspectedEvidence.contentPreview);
                    showToast('info', 'Copied to Clipboard', 'Evidence content copied.');
                  }}
                  className="absolute right-3 top-3 rounded bg-slate-800 p-1.5 text-slate-300 hover:text-white"
                  title="Copy evidence"
                >
                  <Copy className="h-3.5 w-3.5" />
                </button>
                <pre className="whitespace-pre-wrap leading-relaxed">
                  {inspectedEvidence.contentPreview}
                </pre>
              </div>
            )}

            <div className="flex justify-between items-center pt-3 border-t border-slate-800">
              <span className="text-[11px] text-slate-500">Recorded by: {inspectedEvidence.author}</span>
              <button
                type="button"
                onClick={() => setInspectedEvidence(null)}
                className="rounded-lg bg-slate-800 px-4 py-2 text-xs font-semibold text-white hover:bg-slate-700"
              >
                Close
              </button>
            </div>
          </div>
        </Modal>
      )}

      {/* Delete Confirmation */}
      {evidenceToDelete && (
        <ConfirmationDialog
          isOpen={!!evidenceToDelete}
          onClose={() => setEvidenceToDelete(null)}
          onConfirm={() => deleteEvidence(evidenceToDelete.id)}
          title="Delete Evidence Artifact"
          description={`Are you sure you want to delete "${evidenceToDelete.title}"?`}
          confirmText="Delete Artifact"
          isDestructive={true}
        />
      )}
    </div>
  );
};
