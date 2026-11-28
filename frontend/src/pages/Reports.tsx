import React, { useState } from 'react';
import {
  FileText,
  Download,
  Plus,
  FileSpreadsheet,
  Trash2,
  Eye,
  Calendar,
  Layers,
  ShieldCheck,
  ExternalLink,
  CheckCircle,
  FileCode,
  FileDown
} from 'lucide-react';
import { useApp } from '../context/AppContext';
import { SecurityReport } from '../types';
import { Modal } from '../components/common/Modal';
import { ConfirmationDialog } from '../components/common/ConfirmationDialog';

export const Reports: React.FC = () => {
  const { reports, targets, createReport, deleteReport, exportReportPDF, exportReportCSV, showToast } =
    useApp();

  const [isGenerateModalOpen, setIsGenerateModalOpen] = useState(false);
  const [selectedReportDetail, setSelectedReportDetail] = useState<SecurityReport | null>(null);
  const [reportToDelete, setReportToDelete] = useState<SecurityReport | null>(null);

  // Form State
  const [reportTitle, setReportTitle] = useState('');
  const [selectedTargetId, setSelectedTargetId] = useState(targets[0]?.id || '');
  const [authorName, setAuthorName] = useState('Chief Application Security Assessor');
  const [reportFormat, setReportFormat] = useState<'pdf' | 'csv' | 'json'>('pdf');
  const [isGenerating, setIsGenerating] = useState(false);

  const handleOpenGenerate = () => {
    const defaultTarget = targets[0];
    setReportTitle(`Executive Security Assessment Report — ${defaultTarget ? defaultTarget.name : 'Web App'}`);
    setSelectedTargetId(defaultTarget ? defaultTarget.id : '');
    setIsGenerateModalOpen(true);
  };

  const handleTargetChange = (targetId: string) => {
    setSelectedTargetId(targetId);
    const t = targets.find((item) => item.id === targetId);
    if (t) {
      setReportTitle(`Executive Security Assessment Report — ${t.name}`);
    }
  };

  const handleSubmitGenerate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedTargetId || !reportTitle) return;

    setIsGenerating(true);
    try {
      const created = await createReport({
        title: reportTitle,
        targetId: selectedTargetId,
        author: authorName,
        format: reportFormat
      });
      setIsGenerateModalOpen(false);

      // Offer immediate export
      if (reportFormat === 'pdf') {
        await exportReportPDF(created);
      } else if (reportFormat === 'csv') {
        await exportReportCSV(created);
      }
    } catch (err: any) {
      showToast('error', 'Generation Error', err.message);
    } finally {
      setIsGenerating(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold text-white tracking-wide">Security Assessment Reports</h2>
          <p className="text-xs text-slate-400 mt-1">
            Compile formal security deliverables, executive summaries, and downloadable PDF/CSV audit reports.
          </p>
        </div>

        <button
          onClick={handleOpenGenerate}
          className="flex items-center gap-2 rounded-xl bg-blue-600 px-4 py-2 text-xs sm:text-sm font-semibold text-white shadow-glow-sm hover:bg-blue-500 transition-all self-start sm:self-auto"
        >
          <Plus className="h-4 w-4" />
          Generate New Report
        </button>
      </div>

      {/* Reports Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-5">
        {reports.map((report) => (
          <div
            key={report.id}
            onClick={() => setSelectedReportDetail(report)}
            className="group glass-card rounded-xl border border-slate-800 p-5 hover:border-blue-500/30 hover:shadow-glow-sm transition-all cursor-pointer flex flex-col justify-between"
          >
            <div>
              {/* Header Badges */}
              <div className="flex items-start justify-between gap-2">
                <div className="flex items-center gap-2">
                  <span className="flex h-7 w-7 items-center justify-center rounded-lg bg-blue-500/10 text-blue-400 border border-blue-500/20">
                    <FileText className="h-4 w-4" />
                  </span>
                  <span className="rounded bg-slate-800 px-2 py-0.5 text-[10px] font-semibold text-slate-300 font-mono">
                    {report.id}
                  </span>
                </div>

                <div className="flex items-center gap-1">
                  <button
                    onClick={(e) => {
                      e.stopPropagation();
                      exportReportPDF(report);
                    }}
                    className="rounded p-1 text-slate-400 hover:text-white hover:bg-slate-800 transition-colors"
                    title="Direct PDF Download"
                  >
                    <Download className="h-3.5 w-3.5" />
                  </button>
                  <button
                    onClick={(e) => {
                      e.stopPropagation();
                      setReportToDelete(report);
                    }}
                    className="rounded p-1 text-slate-500 hover:text-rose-400 hover:bg-slate-800 transition-colors"
                    title="Delete report"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>

              {/* Title & Target */}
              <h3 className="mt-3 text-sm font-bold text-white group-hover:text-blue-400 transition-colors line-clamp-2">
                {report.title}
              </h3>

              <div className="mt-2 flex items-center justify-between text-xs text-slate-400">
                <span className="truncate">{report.targetName}</span>
                <span className="font-mono text-slate-500 text-[11px] shrink-0">{report.assessmentDate}</span>
              </div>

              {/* Executive Summary Snippet */}
              <p className="mt-2.5 text-xs text-slate-300 line-clamp-3 leading-relaxed">
                {report.summary.executiveSummary}
              </p>

              {/* Metrics Pills */}
              <div className="mt-4 grid grid-cols-3 gap-1.5 rounded-lg bg-slate-950 p-2.5 text-center border border-slate-800/80 text-xs">
                <div>
                  <span className="text-[10px] text-slate-500 uppercase block font-semibold">Total</span>
                  <span className="font-bold text-white mt-0.5 block">{report.summary.totalVulnerabilities}</span>
                </div>
                <div>
                  <span className="text-[10px] text-rose-400 uppercase block font-semibold">Critical</span>
                  <span className="font-bold text-rose-400 mt-0.5 block">{report.summary.critical}</span>
                </div>
                <div>
                  <span className="text-[10px] text-blue-400 uppercase block font-semibold">Score</span>
                  <span className="font-bold text-blue-400 mt-0.5 block">{report.summary.overallScore}/100</span>
                </div>
              </div>
            </div>

            {/* Bottom Actions */}
            <div className="mt-4 pt-3 border-t border-slate-800/80 flex items-center justify-between text-xs">
              <span className="text-[11px] text-slate-500 truncate">By: {report.author.split(' ')[0]}</span>

              <div className="flex items-center gap-1.5">
                <button
                  type="button"
                  onClick={(e) => {
                    e.stopPropagation();
                    exportReportCSV(report);
                  }}
                  className="flex items-center gap-1 rounded bg-slate-800/80 px-2 py-1 text-[11px] font-semibold text-slate-300 hover:text-white border border-slate-700"
                  title="Export Findings to CSV"
                >
                  <FileSpreadsheet className="h-3 w-3 text-emerald-400" />
                  CSV
                </button>
                <button
                  type="button"
                  onClick={(e) => {
                    e.stopPropagation();
                    exportReportPDF(report);
                  }}
                  className="flex items-center gap-1 rounded bg-blue-600/20 px-2 py-1 text-[11px] font-semibold text-blue-300 hover:bg-blue-600 hover:text-white border border-blue-500/30 transition-all shadow-glow-sm"
                  title="Export Formal Report to PDF"
                >
                  <FileDown className="h-3 w-3" />
                  PDF
                </button>
              </div>
            </div>
          </div>
        ))}
      </div>

      {reports.length === 0 && (
        <div className="glass-card rounded-xl border border-dashed border-slate-800 p-12 text-center">
          <FileText className="h-10 w-10 text-slate-600 mx-auto mb-3" />
          <h3 className="text-sm font-semibold text-white">No Security Reports Generated</h3>
          <p className="text-xs text-slate-400 mt-1 max-w-sm mx-auto">
            Generate an executive cybersecurity report with complete vulnerability catalogs and remediation guidelines.
          </p>
          <button
            onClick={handleOpenGenerate}
            className="mt-4 rounded-lg bg-blue-600 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-500"
          >
            Generate Report
          </button>
        </div>
      )}

      {/* Modal: Generate Report */}
      <Modal
        isOpen={isGenerateModalOpen}
        onClose={() => setIsGenerateModalOpen(false)}
        title="Generate Security Assessment Report"
        subtitle="Compile target vulnerability findings into formal executive documentation."
        maxWidth="lg"
      >
        <form onSubmit={handleSubmitGenerate} className="space-y-4">
          <div>
            <label className="block text-xs font-semibold text-slate-300 uppercase tracking-wider mb-1">
              Report Title *
            </label>
            <input
              type="text"
              required
              value={reportTitle}
              onChange={(e) => setReportTitle(e.target.value)}
              placeholder="e.g. Q4 Web Application Security Assessment"
              className="w-full rounded-lg bg-slate-950 border border-slate-800 p-2.5 text-xs text-white focus:border-blue-500 focus:outline-none"
            />
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="block text-xs font-semibold text-slate-300 uppercase tracking-wider mb-1">
                Target Application *
              </label>
              <select
                value={selectedTargetId}
                onChange={(e) => handleTargetChange(e.target.value)}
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
                Initial Export Format
              </label>
              <select
                value={reportFormat}
                onChange={(e) => setReportFormat(e.target.value as any)}
                className="w-full rounded-lg bg-slate-950 border border-slate-800 p-2 text-xs text-white focus:border-blue-500 focus:outline-none"
              >
                <option value="pdf">Formal PDF Document</option>
                <option value="csv">Findings Spreadsheet (CSV)</option>
              </select>
            </div>
          </div>

          <div>
            <label className="block text-xs font-semibold text-slate-300 uppercase tracking-wider mb-1">
              Lead Security Assessor / Author
            </label>
            <input
              type="text"
              value={authorName}
              onChange={(e) => setAuthorName(e.target.value)}
              placeholder="e.g. Lead Penetration Tester"
              className="w-full rounded-lg bg-slate-950 border border-slate-800 p-2 text-xs text-white focus:border-blue-500 focus:outline-none"
            />
          </div>

          <div className="rounded-lg bg-blue-950/20 p-3 border border-blue-900/40 text-xs text-slate-300">
            <span className="font-semibold text-blue-300 block mb-0.5">Automated Report Compilation</span>
            The report will automatically aggregate all discovered vulnerabilities, severities, CVSS scores, and remediation recommendations associated with the selected target application.
          </div>

          <div className="flex justify-end gap-3 pt-3 border-t border-slate-800">
            <button
              type="button"
              onClick={() => setIsGenerateModalOpen(false)}
              className="rounded-lg px-4 py-2 text-xs font-medium text-slate-400 hover:bg-slate-800 hover:text-white"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={isGenerating}
              className="rounded-lg bg-blue-600 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-500 shadow-glow-sm"
            >
              {isGenerating ? 'Compiling Report...' : 'Generate & Download'}
            </button>
          </div>
        </form>
      </Modal>

      {/* Inspect Report Detail Modal */}
      {selectedReportDetail && (
        <Modal
          isOpen={!!selectedReportDetail}
          onClose={() => setSelectedReportDetail(null)}
          title={selectedReportDetail.title}
          subtitle={`Report Ref: ${selectedReportDetail.id} • Target: ${selectedReportDetail.targetName}`}
          maxWidth="2xl"
        >
          <div className="space-y-4">
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5 text-center text-xs">
              <div className="rounded-lg bg-slate-950 p-2.5 border border-slate-800">
                <span className="text-[10px] text-slate-500 block">Assessment Target</span>
                <span className="font-semibold text-white truncate block mt-0.5">
                  {selectedReportDetail.targetName}
                </span>
              </div>
              <div className="rounded-lg bg-slate-950 p-2.5 border border-slate-800">
                <span className="text-[10px] text-slate-500 block">Assessment Date</span>
                <span className="font-mono text-white block mt-0.5">
                  {selectedReportDetail.assessmentDate}
                </span>
              </div>
              <div className="rounded-lg bg-slate-950 p-2.5 border border-slate-800">
                <span className="text-[10px] text-slate-500 block">Posture Score</span>
                <span className="font-bold text-blue-400 block mt-0.5">
                  {selectedReportDetail.summary.overallScore}/100
                </span>
              </div>
              <div className="rounded-lg bg-slate-950 p-2.5 border border-slate-800">
                <span className="text-[10px] text-slate-500 block">Critical Issues</span>
                <span className="font-bold text-rose-400 block mt-0.5">
                  {selectedReportDetail.summary.critical}
                </span>
              </div>
            </div>

            <div>
              <h4 className="text-xs font-bold uppercase tracking-wider text-slate-400 mb-1">
                Executive Summary
              </h4>
              <p className="text-xs text-slate-300 leading-relaxed rounded-lg bg-slate-950 p-3.5 border border-slate-800">
                {selectedReportDetail.summary.executiveSummary}
              </p>
            </div>

            <div>
              <h4 className="text-xs font-bold uppercase tracking-wider text-slate-400 mb-1">
                Assessment Scope
              </h4>
              <ul className="rounded-lg bg-slate-950 p-3 border border-slate-800 space-y-1 text-xs text-slate-300 font-mono">
                {selectedReportDetail.summary.scope.map((item, idx) => (
                  <li key={idx} className="flex items-center gap-2">
                    <span className="text-blue-400">•</span>
                    {item}
                  </li>
                ))}
              </ul>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 pt-3 border-t border-slate-800">
              <span className="text-xs text-slate-400">Author: {selectedReportDetail.author}</span>

              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => exportReportCSV(selectedReportDetail)}
                  className="flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs text-slate-200 hover:text-white"
                >
                  <FileSpreadsheet className="h-4 w-4 text-emerald-400" />
                  Download CSV
                </button>
                <button
                  type="button"
                  onClick={() => exportReportPDF(selectedReportDetail)}
                  className="flex items-center gap-1.5 rounded-lg bg-blue-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-blue-500 shadow-glow-sm"
                >
                  <Download className="h-4 w-4" />
                  Download PDF Report
                </button>
              </div>
            </div>
          </div>
        </Modal>
      )}

      {/* Delete Confirmation */}
      {reportToDelete && (
        <ConfirmationDialog
          isOpen={!!reportToDelete}
          onClose={() => setReportToDelete(null)}
          onConfirm={() => deleteReport(reportToDelete.id)}
          title="Delete Security Report"
          description={`Are you sure you want to delete "${reportToDelete.title}"?`}
          confirmText="Delete Report"
          isDestructive={true}
        />
      )}
    </div>
  );
};
