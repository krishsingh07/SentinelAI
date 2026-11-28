import React, { useState, useEffect, useRef } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  Radar,
  Play,
  Square,
  CheckCircle2,
  AlertTriangle,
  XCircle,
  ShieldCheck,
  Terminal,
  Activity,
  BrainCircuit,
  Layers,
  Clock,
  ExternalLink,
  ChevronRight,
  ShieldAlert,
  Server,
  Download,
  RotateCcw
} from 'lucide-react';
import { useApp } from '../context/AppContext';
import { PASSIVE_CHECK_CATALOG, scansService } from '../services/scansService';
import { ScanType, Target } from '../types';
import { ConfirmationDialog } from '../components/common/ConfirmationDialog';

export const SecurityScanner: React.FC = () => {
  const [searchParams] = useSearchParams();
  const preselectedTargetId = searchParams.get('targetId');

  const {
    targets,
    scans,
    isScanning,
    activeScan,
    activeScanProgress,
    activeScanLogs,
    startScan
  } = useApp();

  const [selectedTargetId, setSelectedTargetId] = useState<string>('');
  const [selectedScanType, setSelectedScanType] = useState<ScanType>('full_passive');
  const [selectedChecks, setSelectedChecks] = useState<string[]>(
    PASSIVE_CHECK_CATALOG.map((c) => c.id)
  );

  // Authorization modal
  const [showAuthConfirmModal, setShowAuthConfirmModal] = useState(false);
  const [inspectedScanId, setInspectedScanId] = useState<string | null>(null);

  const logsEndRef = useRef<HTMLDivElement>(null);

  // Set default target
  useEffect(() => {
    if (preselectedTargetId && targets.some((t) => t.id === preselectedTargetId)) {
      setSelectedTargetId(preselectedTargetId);
    } else if (targets.length > 0 && !selectedTargetId) {
      setSelectedTargetId(targets[0].id);
    }
  }, [preselectedTargetId, targets, selectedTargetId]);

  // Auto-scroll terminal logs during scan
  useEffect(() => {
    if (logsEndRef.current) {
      logsEndRef.current.scrollIntoView({ behavior: 'smooth' });
    }
  }, [activeScanLogs]);

  const selectedTarget = targets.find((t) => t.id === selectedTargetId);

  const handleToggleCheck = (checkId: string) => {
    if (selectedChecks.includes(checkId)) {
      setSelectedChecks(selectedChecks.filter((id) => id !== checkId));
    } else {
      setSelectedChecks([...selectedChecks, checkId]);
    }
  };

  const handleSelectAllChecks = () => {
    if (selectedChecks.length === PASSIVE_CHECK_CATALOG.length) {
      setSelectedChecks([]);
    } else {
      setSelectedChecks(PASSIVE_CHECK_CATALOG.map((c) => c.id));
    }
  };

  const handleStartScanClick = () => {
    if (!selectedTarget) return;
    // Always trigger authorization check before scan execution
    setShowAuthConfirmModal(true);
  };

  const handleConfirmedStartScan = async () => {
    if (!selectedTarget) return;
    await startScan(selectedTarget, selectedScanType, selectedChecks);
  };

  // Currently inspected scan for review
  const displayScan = inspectedScanId
    ? scans.find((s) => s.id === inspectedScanId)
    : activeScan || scans[0];

  return (
    <div className="space-y-6">
      {/* Page Title */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2">
            <h2 className="text-xl font-bold text-white tracking-wide">Security Assessment Scanner</h2>
            <span className="rounded-full bg-blue-500/10 px-2.5 py-0.5 text-[10px] font-semibold text-blue-400 border border-blue-500/20">
              Passive Engine v3.2
            </span>
          </div>
          <p className="text-xs text-slate-400 mt-1">
            Simulate authorized passive web application assessments, TLS audits, and header hardening inspections.
          </p>
        </div>
      </div>

      {/* Top Configuration & Launcher Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Left 2 Cols: Target & Check Configuration */}
        <div className="lg:col-span-2 space-y-5">
          {/* Target & Profile Selection Card */}
          <div className="glass-card rounded-xl border border-slate-800 p-5">
            <h3 className="text-sm font-semibold text-white mb-3">1. Select Target Application & Profile</h3>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <label className="block text-xs font-semibold text-slate-400 uppercase tracking-wider mb-1.5">
                  Assessment Target *
                </label>
                <select
                  disabled={isScanning}
                  value={selectedTargetId}
                  onChange={(e) => setSelectedTargetId(e.target.value)}
                  className="w-full rounded-lg bg-slate-950 border border-slate-800 p-2.5 text-xs text-white focus:border-blue-500 focus:outline-none"
                >
                  {targets
                    .filter((t) => t.isDemo || t.authorizationStatus === 'authorized')
                    .map((t) => {
                      const statusLabel = t.isDemo
                        ? (t.authorizationStatus === 'pending' ? 'simulated' : t.authorizationStatus)
                        : t.authorizationStatus;
                      return (
                        <option key={t.id} value={t.id}>
                          {t.isDemo ? '[SIMULATED DEMO] ' : ''}{t.name} ({statusLabel})
                        </option>
                      );
                    })}
                </select>
                {selectedTarget && (
                  <div className="mt-2 flex items-center justify-between text-[11px] text-slate-400">
                    <span className="font-mono truncate">{selectedTarget.url}</span>
                    <span
                      className={`font-semibold capitalize ${
                        selectedTarget.isDemo
                          ? 'text-cyan-400'
                          : selectedTarget.authorizationStatus === 'authorized'
                          ? 'text-emerald-400'
                          : 'text-amber-400'
                      }`}
                    >
                      {selectedTarget.isDemo && selectedTarget.authorizationStatus === 'pending'
                        ? 'simulated'
                        : selectedTarget.authorizationStatus}
                    </span>
                  </div>
                )}
              </div>

              <div>
                <label className="block text-xs font-semibold text-slate-400 uppercase tracking-wider mb-1.5">
                  Scan Profile *
                </label>
                <select
                  disabled={isScanning}
                  value={selectedScanType}
                  onChange={(e) => setSelectedScanType(e.target.value as ScanType)}
                  className="w-full rounded-lg bg-slate-950 border border-slate-800 p-2.5 text-xs text-white focus:border-blue-500 focus:outline-none"
                >
                  <option value="full_passive">Full Passive Security Baseline</option>
                  <option value="headers_and_tls">HTTP Headers & TLS Cryptography Audit</option>
                  <option value="owasp_top10_audit">OWASP Top 10 Passive Heuristics</option>
                  <option value="api_security">REST / GraphQL API Exposure Audit</option>
                  <option value="passive_quick">Quick Header Health Check (Fast)</option>
                </select>
                <p className="mt-2 text-[11px] text-slate-400">
                  Non-intrusive heuristic queries simulating production security assessment standards.
                </p>
              </div>
            </div>
          </div>

          {/* Security Checks Selection */}
          <div className="glass-card rounded-xl border border-slate-800 p-5">
            <div className="flex items-center justify-between mb-3">
              <div>
                <h3 className="text-sm font-semibold text-white">2. Passive Security Checks Selection</h3>
                <p className="text-xs text-slate-400">Choose automated test modules to execute</p>
              </div>
              <button
                type="button"
                disabled={isScanning}
                onClick={handleSelectAllChecks}
                className="text-xs text-blue-400 hover:text-blue-300 font-medium"
              >
                {selectedChecks.length === PASSIVE_CHECK_CATALOG.length ? 'Deselect All' : 'Select All'}
              </button>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
              {PASSIVE_CHECK_CATALOG.map((chk) => {
                const isSelected = selectedChecks.includes(chk.id);
                return (
                  <div
                    key={chk.id}
                    onClick={() => !isScanning && handleToggleCheck(chk.id)}
                    className={`flex items-start gap-2.5 rounded-lg border p-3 cursor-pointer transition-all ${
                      isSelected
                        ? 'border-blue-500/40 bg-blue-500/5'
                        : 'border-slate-800/80 bg-slate-950/40 hover:border-slate-700'
                    } ${isScanning ? 'opacity-60 cursor-not-allowed' : ''}`}
                  >
                    <input
                      type="checkbox"
                      checked={isSelected}
                      disabled={isScanning}
                      onChange={() => {}}
                      className="mt-0.5 rounded border-slate-700 bg-slate-900 text-blue-600 focus:ring-0 focus:ring-offset-0"
                    />
                    <div className="flex-1 min-w-0">
                      <div className="flex items-center justify-between gap-1">
                        <span className="text-xs font-semibold text-white truncate">{chk.name}</span>
                        <span className="rounded bg-slate-800 px-1.5 py-0.2 text-[9px] font-medium text-slate-400 shrink-0">
                          {chk.category}
                        </span>
                      </div>
                      <p className="mt-0.5 text-[11px] text-slate-400 line-clamp-1">{chk.description}</p>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        </div>

        {/* Right Col: Launcher & Realtime Engine Status */}
        <div className="space-y-5">
          <div className="glass-card rounded-xl border border-slate-800 p-5 flex flex-col justify-between">
            <div>
              <div className="flex items-center justify-between pb-3 border-b border-slate-800">
                <span className="text-xs font-bold uppercase tracking-wider text-white">Scanner Engine</span>
                <span
                  className={`flex items-center gap-1.5 rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                    isScanning
                      ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/30'
                      : 'bg-slate-800 text-slate-400'
                  }`}
                >
                  <span
                    className={`h-1.5 w-1.5 rounded-full ${
                      isScanning ? 'bg-emerald-400 animate-ping' : 'bg-slate-500'
                    }`}
                  />
                  {isScanning ? 'SCANNING ACTIVE' : 'ENGINE READY'}
                </span>
              </div>

              {/* Progress visualizer */}
              <div className="mt-5 text-center">
                <div className="relative inline-flex items-center justify-center">
                  <div
                    className={`h-28 w-28 rounded-full border-4 flex items-center justify-center transition-colors ${
                      isScanning
                        ? 'border-blue-500/40 border-t-blue-400 animate-spin'
                        : 'border-slate-800'
                    }`}
                  />
                  <div className="absolute flex flex-col items-center">
                    <Radar className={`h-8 w-8 ${isScanning ? 'text-blue-400' : 'text-slate-500'}`} />
                    <span className="text-xs font-bold text-white mt-1">
                      {isScanning ? `${activeScanProgress}%` : 'Idle'}
                    </span>
                  </div>
                </div>

                <div className="mt-4">
                  <div className="h-2 w-full overflow-hidden rounded-full bg-slate-950 border border-slate-800">
                    <div
                      className="h-full bg-gradient-to-r from-blue-600 to-indigo-500 transition-all duration-300"
                      style={{ width: `${isScanning ? activeScanProgress : 0}%` }}
                    />
                  </div>
                  <span className="mt-1.5 block text-[11px] text-slate-400">
                    {isScanning
                      ? `Assessing ${selectedChecks.length} passive modules...`
                      : 'Ready to initiate assessment'}
                  </span>
                </div>
              </div>
            </div>

            {/* Launch / Abort Action */}
            <div className="mt-6 pt-4 border-t border-slate-800">
              <button
                type="button"
                disabled={isScanning || !selectedTarget || selectedChecks.length === 0}
                onClick={handleStartScanClick}
                className={`w-full flex items-center justify-center gap-2 rounded-xl py-3 text-xs sm:text-sm font-bold text-white transition-all shadow-glow-sm ${
                  isScanning
                    ? 'bg-slate-800 cursor-not-allowed text-slate-400'
                    : 'bg-blue-600 hover:bg-blue-500'
                }`}
              >
                {isScanning ? (
                  <>
                    <Activity className="h-4 w-4 animate-spin" />
                    Assessment in Progress...
                  </>
                ) : (
                  <>
                    <Play className="h-4 w-4" />
                    Start Security Assessment
                  </>
                )}
              </button>

              <div className="mt-2.5 rounded bg-slate-950/60 p-2 text-[10px] text-slate-400 text-center border border-slate-800/80">
                Explicit authorization confirmed prior to each execution.
              </div>
            </div>
          </div>

          {/* Historical Scans Shortcut */}
          <div className="glass-card rounded-xl border border-slate-800 p-4">
            <h4 className="text-xs font-bold uppercase tracking-wider text-slate-400 mb-2">Recent Scans</h4>
            <div className="space-y-1.5 max-h-48 overflow-y-auto">
              {scans.slice(0, 5).map((s) => (
                <div
                  key={s.id}
                  onClick={() => setInspectedScanId(s.id)}
                  className={`flex items-center justify-between p-2 rounded-lg text-xs cursor-pointer transition-colors ${
                    (displayScan?.id === s.id)
                      ? 'bg-blue-600/15 text-blue-300 border border-blue-500/30'
                      : 'bg-slate-950/40 text-slate-300 hover:bg-slate-900'
                  }`}
                >
                  <div className="truncate pr-2">
                    <p className="font-semibold truncate">{s.targetName}</p>
                    <span className="text-[10px] text-slate-500">{s.startTime.split(' ')[0]}</span>
                  </div>
                  <span className="shrink-0 text-[10px] rounded bg-slate-800 px-1.5 py-0.5">
                    {s.findingsCount.critical + s.findingsCount.high + s.findingsCount.medium} Findings
                  </span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>

      {/* Real-time Assessment Terminal Console & Check Results */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Terminal Live Output */}
        <div className="rounded-xl border border-slate-800 bg-sentinel-darkest p-4 font-mono shadow-xl flex flex-col h-96">
          <div className="flex items-center justify-between pb-3 border-b border-slate-800/80 text-xs">
            <div className="flex items-center gap-2">
              <Terminal className="h-4 w-4 text-blue-400" />
              <span className="font-semibold text-slate-300">Sentinel Scanner Terminal Output</span>
            </div>
            <div className="flex items-center gap-2.5">
              {displayScan && (
                <button
                  type="button"
                  onClick={() => scansService.downloadLogs(displayScan)}
                  className="flex items-center gap-1 rounded bg-slate-800 px-2 py-0.5 text-[10px] text-slate-300 hover:text-white border border-slate-700 transition-colors"
                  title="Export raw scan log"
                >
                  <Download className="h-3 w-3" />
                  Save .log
                </button>
              )}
              <div className="flex items-center gap-1.5">
                <span className="h-2.5 w-2.5 rounded-full bg-red-500/60" />
                <span className="h-2.5 w-2.5 rounded-full bg-amber-500/60" />
                <span className="h-2.5 w-2.5 rounded-full bg-emerald-500/60" />
              </div>
            </div>
          </div>

          <div className="flex-1 overflow-y-auto pt-3 space-y-1.5 text-[11px] leading-relaxed">
            {isScanning ? (
              activeScanLogs.map((log) => (
                <div key={log.id} className="flex items-start gap-2">
                  <span className="text-slate-500 shrink-0">[{log.timestamp}]</span>
                  <span
                    className={
                      log.level === 'error'
                        ? 'text-rose-400 font-semibold'
                        : log.level === 'warn'
                        ? 'text-amber-400'
                        : log.level === 'success'
                        ? 'text-emerald-400 font-semibold'
                        : 'text-slate-300'
                    }
                  >
                    {log.message}
                  </span>
                </div>
              ))
            ) : displayScan && displayScan.logs ? (
              displayScan.logs.map((log) => (
                <div key={log.id} className="flex items-start gap-2">
                  <span className="text-slate-500 shrink-0">[{log.timestamp}]</span>
                  <span
                    className={
                      log.level === 'error'
                        ? 'text-rose-400 font-semibold'
                        : log.level === 'warn'
                        ? 'text-amber-400'
                        : log.level === 'success'
                        ? 'text-emerald-400 font-semibold'
                        : 'text-slate-300'
                    }
                  >
                    {log.message}
                  </span>
                </div>
              ))
            ) : (
              <div className="text-slate-500 py-8 text-center">
                Terminal listening. Initiate assessment above to stream live scanner logs.
              </div>
            )}
            <div ref={logsEndRef} />
          </div>
        </div>

        {/* Inspection / Results Checks Summary */}
        <div className="glass-card rounded-xl border border-slate-800 p-5 flex flex-col h-96 overflow-hidden">
          <div className="flex items-center justify-between pb-3 border-b border-slate-800">
            <div>
              <h3 className="text-sm font-semibold text-white">Assessment Checks & Findings</h3>
              <p className="text-xs text-slate-400">
                {displayScan ? `Displaying results for ${displayScan.targetName}` : 'No scan active'}
              </p>
            </div>
            {displayScan && (
              <div className="flex items-center gap-2 text-xs">
                <span className="text-rose-400 font-bold">{displayScan.findingsCount.critical} Crit</span>
                <span className="text-slate-600">•</span>
                <span className="text-orange-400 font-bold">{displayScan.findingsCount.high} High</span>
                <span className="text-slate-600">•</span>
                <span className="text-amber-400 font-bold">{displayScan.findingsCount.medium} Med</span>
              </div>
            )}
          </div>

          <div className="flex-1 overflow-y-auto pt-3 space-y-2.5 pr-1">
            {displayScan && (displayScan.advisoryRiskPrediction || displayScan.advisory_risk_prediction) && (
              <div className="rounded-lg border border-violet-500/30 bg-violet-950/20 p-3 text-xs">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-1.5 font-semibold text-violet-300">
                    <BrainCircuit className="h-4 w-4" />
                    <span>ML Advisory Risk: {(displayScan.advisoryRiskPrediction || displayScan.advisory_risk_prediction)?.advisory_risk_level}</span>
                  </div>
                  <span className="text-[10px] uppercase font-bold text-violet-400 bg-violet-500/10 px-2 py-0.5 rounded">
                    ML Advisory Insight
                  </span>
                </div>
                <p className="mt-1 text-[11px] text-slate-400">
                  {(displayScan.advisoryRiskPrediction || displayScan.advisory_risk_prediction)?.note}
                </p>
              </div>
            )}
            {displayScan && displayScan.checksRun && displayScan.checksRun.length > 0 ? (
              displayScan.checksRun.map((chk) => (
                <div
                  key={chk.id}
                  className="rounded-lg bg-slate-950/50 border border-slate-800/80 p-3 text-xs"
                >
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-2">
                      {chk.status === 'passed' && (
                        <CheckCircle2 className="h-4 w-4 text-emerald-400 shrink-0" />
                      )}
                      {chk.status === 'warning' && (
                        <AlertTriangle className="h-4 w-4 text-amber-400 shrink-0" />
                      )}
                      {chk.status === 'failed' && (
                        <XCircle className="h-4 w-4 text-rose-400 shrink-0" />
                      )}
                      <span className="font-semibold text-white">{chk.name}</span>
                    </div>
                    <span
                      className={`text-[10px] font-bold uppercase tracking-wider rounded px-1.5 py-0.5 ${
                        chk.status === 'passed'
                          ? 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/20'
                          : chk.status === 'warning'
                          ? 'bg-amber-500/10 text-amber-400 border border-amber-500/20'
                          : 'bg-rose-500/10 text-rose-400 border border-rose-500/20'
                      }`}
                    >
                      {chk.status}
                    </span>
                  </div>

                  <p className="mt-1 text-slate-300 text-[11px] leading-snug">{chk.description}</p>

                  {chk.evidenceSnippet && (
                    <div className="mt-2 rounded bg-slate-900 p-2 font-mono text-[10px] text-amber-300/90 border border-slate-800 truncate">
                      {chk.evidenceSnippet}
                    </div>
                  )}
                </div>
              ))
            ) : (
              <div className="text-center py-16 text-slate-500 text-xs">
                No check records to display. Run a security scan to evaluate target security posture.
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Mandatory Permission Confirmation Dialog */}
      {selectedTarget && (
        <ConfirmationDialog
          isOpen={showAuthConfirmModal}
          onClose={() => setShowAuthConfirmModal(false)}
          onConfirm={handleConfirmedStartScan}
          title="Mandatory Permission & Authorization Check"
          description={`You are about to launch an automated passive assessment on "${selectedTarget.name}" (${selectedTarget.url}). Sign-off record: ${selectedTarget.authorizedBy}. Do you confirm that you hold legitimate authority to assess this target?`}
          confirmText="Yes, I am Authorized — Start Scan"
          cancelText="Cancel"
          isAuthorization={true}
        />
      )}
    </div>
  );
};
