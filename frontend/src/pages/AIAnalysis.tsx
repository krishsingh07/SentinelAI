import React, { useState, useEffect } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  Bot,
  Sparkles,
  Send,
  ShieldCheck,
  Code2,
  AlertOctagon,
  CheckCircle,
  HelpCircle,
  Copy,
  Layers,
  ArrowRight,
  ShieldAlert,
  Terminal,
  RefreshCw
} from 'lucide-react';
import { useApp } from '../context/AppContext';
import { aiService } from '../services/aiService';
import { AIAnalysisResult } from '../types';

export const AIAnalysis: React.FC = () => {
  const [searchParams] = useSearchParams();
  const preselectedVulnId = searchParams.get('vulnId');

  const { vulnerabilities, showToast } = useApp();

  const [promptInput, setPromptInput] = useState('');
  const [selectedVulnId, setSelectedVulnId] = useState<string>('');
  const [focusArea, setFocusArea] = useState<'comprehensive' | 'executive_summary' | 'developer_fix' | 'retest_guide'>('comprehensive');
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [analysisResult, setAnalysisResult] = useState<AIAnalysisResult | null>(null);

  // Prepopulate if vulnId provided
  useEffect(() => {
    if (preselectedVulnId) {
      setSelectedVulnId(preselectedVulnId);
      const matched = vulnerabilities.find((v) => v.id === preselectedVulnId);
      if (matched) {
        setPromptInput(`Analyze and explain security risk for: ${matched.name} (${matched.cwe})`);
      }
    }
  }, [preselectedVulnId, vulnerabilities]);

  // Handle selected vulnerability dropdown change
  const handleSelectVuln = (vulnId: string) => {
    setSelectedVulnId(vulnId);
    if (!vulnId) return;
    const matched = vulnerabilities.find((v) => v.id === vulnId);
    if (matched) {
      setPromptInput(`Analyze and provide remediation guidance for ${matched.name} on ${matched.targetName}`);
    }
  };

  const handleRunAnalysis = async (customQuery?: string) => {
    const query = customQuery || promptInput;
    if (!query.trim()) return;

    setIsAnalyzing(true);
    try {
      const selectedVuln = vulnerabilities.find((v) => v.id === selectedVulnId);
      const result = await aiService.analyze({
        vulnerability: selectedVuln,
        customPrompt: query,
        focusArea
      });
      setAnalysisResult(result);
      showToast('success', 'AI Analysis Generated', 'AI security intelligence output ready.');
    } catch (err: any) {
      showToast('error', 'AI Analysis Failed', err.message);
    } finally {
      setIsAnalyzing(false);
    }
  };

  const handleQuickTemplate = (templatePrompt: string, area: 'comprehensive' | 'executive_summary' | 'developer_fix' | 'retest_guide' = 'comprehensive') => {
    setPromptInput(templatePrompt);
    setFocusArea(area);
    handleRunAnalysis(templatePrompt);
  };

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2">
            <h2 className="text-xl font-bold text-white tracking-wide">AI Security Assistant</h2>
            <span className="rounded-full bg-purple-500/15 px-2.5 py-0.5 text-[10px] font-semibold text-purple-300 border border-purple-500/30 flex items-center gap-1">
              <Sparkles className="h-3 w-3 text-purple-400" />
              DEMO AI INTELLIGENCE
            </span>
          </div>
          <p className="text-xs text-slate-400 mt-1">
            Explain vulnerabilities in plain language, predict business impact, draft developer fixes, and generate retest verification steps.
          </p>
        </div>
      </div>

      {/* Main Analysis Input Interface */}
      <div className="glass-card rounded-xl border border-slate-800 p-5 shadow-lg">
        <div className="space-y-4">
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            {/* Target finding dropdown */}
            <div className="sm:col-span-2">
              <label className="block text-xs font-semibold text-slate-400 uppercase tracking-wider mb-1.5">
                Load Discovered Finding from Inventory
              </label>
              <select
                value={selectedVulnId}
                onChange={(e) => handleSelectVuln(e.target.value)}
                className="w-full rounded-lg bg-slate-950 border border-slate-800 p-2.5 text-xs text-white focus:border-purple-500 focus:outline-none"
              >
                <option value="">-- Choose from recorded vulnerabilities (or type below) --</option>
                {vulnerabilities.map((v) => (
                  <option key={v.id} value={v.id}>
                    [{v.severity.toUpperCase()}] {v.name} ({v.targetName})
                  </option>
                ))}
              </select>
            </div>

            {/* Focus area */}
            <div>
              <label className="block text-xs font-semibold text-slate-400 uppercase tracking-wider mb-1.5">
                Analysis Perspective
              </label>
              <select
                value={focusArea}
                onChange={(e) => setFocusArea(e.target.value as any)}
                className="w-full rounded-lg bg-slate-950 border border-slate-800 p-2.5 text-xs text-white focus:border-purple-500 focus:outline-none"
              >
                <option value="comprehensive">Comprehensive (All Sections)</option>
                <option value="executive_summary">Executive Summary for Leadership</option>
                <option value="developer_fix">Developer Hardening & Code Patch</option>
                <option value="retest_guide">QA & Penetration Retest Guide</option>
              </select>
            </div>
          </div>

          {/* Prompt Text Input */}
          <div>
            <label className="block text-xs font-semibold text-slate-400 uppercase tracking-wider mb-1.5">
              Vulnerability Analysis Query or Custom Payload *
            </label>
            <div className="relative">
              <textarea
                rows={3}
                value={promptInput}
                onChange={(e) => setPromptInput(e.target.value)}
                placeholder="Ask Sentinel AI to explain a vulnerability, analyze potential blast radius, recommend exact headers, or draft reproduction scripts..."
                className="w-full rounded-xl bg-slate-950 border border-slate-800 p-3.5 pr-12 text-xs sm:text-sm text-white placeholder-slate-500 focus:border-purple-500 focus:outline-none focus:ring-1 focus:ring-purple-500 transition-colors"
              />
              <button
                type="button"
                disabled={isAnalyzing || !promptInput.trim()}
                onClick={() => handleRunAnalysis()}
                className={`absolute right-3 bottom-3 flex h-9 w-9 items-center justify-center rounded-lg transition-all ${
                  isAnalyzing || !promptInput.trim()
                    ? 'bg-slate-800 text-slate-600 cursor-not-allowed'
                    : 'bg-purple-600 text-white hover:bg-purple-500 shadow-glow-purple'
                }`}
                aria-label="Generate AI analysis"
              >
                {isAnalyzing ? (
                  <RefreshCw className="h-4 w-4 animate-spin" />
                ) : (
                  <Send className="h-4 w-4" />
                )}
              </button>
            </div>
          </div>

          {/* Quick Preset Prompts */}
          <div className="flex flex-wrap items-center gap-2 pt-1">
            <span className="text-[11px] font-semibold text-slate-500 uppercase">Quick Presets:</span>
            <button
              type="button"
              onClick={() =>
                handleQuickTemplate(
                  'Explain SQL Injection (CWE-89) in simple terms and recommend code fix for Node.js ORM',
                  'developer_fix'
                )
              }
              className="rounded-full bg-slate-900 border border-slate-800 px-3 py-1 text-[11px] text-slate-300 hover:border-purple-500/40 hover:text-purple-300 transition-colors"
            >
              SQL Injection in Simple Terms
            </button>
            <button
              type="button"
              onClick={() =>
                handleQuickTemplate(
                  'Provide hardened Nginx configuration for Content-Security-Policy and HSTS Preload',
                  'developer_fix'
                )
              }
              className="rounded-full bg-slate-900 border border-slate-800 px-3 py-1 text-[11px] text-slate-300 hover:border-purple-500/40 hover:text-purple-300 transition-colors"
            >
              Hardened Nginx CSP & HSTS Config
            </button>
            <button
              type="button"
              onClick={() =>
                handleQuickTemplate(
                  'What is the potential impact of Cross-Site Scripting (XSS) on a patient health portal?',
                  'executive_summary'
                )
              }
              className="rounded-full bg-slate-900 border border-slate-800 px-3 py-1 text-[11px] text-slate-300 hover:border-purple-500/40 hover:text-purple-300 transition-colors"
            >
              XSS Impact on Healthcare Web App
            </button>
            <button
              type="button"
              onClick={() =>
                handleQuickTemplate(
                  'How to retest CORS misconfiguration with arbitrary origin reflection',
                  'retest_guide'
                )
              }
              className="rounded-full bg-slate-900 border border-slate-800 px-3 py-1 text-[11px] text-slate-300 hover:border-purple-500/40 hover:text-purple-300 transition-colors"
            >
              Retest Guide for Permissive CORS
            </button>
          </div>
        </div>
      </div>

      {/* AI Analysis Structured Output */}
      {analysisResult ? (
        <div className="space-y-5">
          {/* Header of Analysis */}
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 glass-card rounded-xl border border-purple-500/30 p-4 bg-purple-950/10">
            <div>
              <div className="flex items-center gap-2">
                <Bot className="h-5 w-5 text-purple-400" />
                <h3 className="text-base font-bold text-white">{analysisResult.title}</h3>
              </div>
              <p className="text-xs text-slate-400 mt-0.5">
                Target vector: <span className="font-mono text-purple-300">{analysisResult.attackVector}</span> • Generated: {analysisResult.generatedAt}
              </p>
            </div>

            <div className="flex items-center gap-2">
              <button
                onClick={() => {
                  navigator.clipboard.writeText(
                    `# ${analysisResult.title}\n\n## Plain Language Explanation\n${analysisResult.simpleExplanation}\n\n## Technical Summary\n${analysisResult.technicalSummary}`
                  );
                  showToast('info', 'Analysis Copied', 'Summary copied to clipboard.');
                }}
                className="flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs text-slate-300 hover:text-white"
              >
                <Copy className="h-3.5 w-3.5" />
                Copy Markdown
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
            {/* Card 1: Plain Language Explanation */}
            <div className="glass-card rounded-xl border border-slate-800 p-5">
              <div className="flex items-center gap-2 pb-3 border-b border-slate-800 text-xs font-bold uppercase tracking-wider text-blue-400">
                <HelpCircle className="h-4 w-4" />
                1. Plain Language Explanation
              </div>
              <p className="mt-3.5 text-xs sm:text-sm text-slate-300 leading-relaxed bg-blue-950/15 p-4 rounded-xl border border-blue-900/30">
                {analysisResult.simpleExplanation}
              </p>
            </div>

            {/* Card 2: Potential Blast Radius & Impact */}
            <div className="glass-card rounded-xl border border-slate-800 p-5">
              <div className="flex items-center gap-2 pb-3 border-b border-slate-800 text-xs font-bold uppercase tracking-wider text-rose-400">
                <AlertOctagon className="h-4 w-4" />
                2. Potential Impact & Threat Vector
              </div>
              <ul className="mt-3.5 space-y-2 text-xs text-slate-300">
                {analysisResult.potentialImpact.map((imp, idx) => (
                  <li key={idx} className="flex items-start gap-2.5 rounded-lg bg-slate-950/40 p-2.5 border border-slate-800/80">
                    <span className="flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-rose-500/10 text-rose-400 font-bold text-[10px] border border-rose-500/20">
                      !
                    </span>
                    <span className="leading-relaxed">{imp}</span>
                  </li>
                ))}
              </ul>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
            {/* Card 3: Recommended Remediation */}
            <div className="glass-card rounded-xl border border-slate-800 p-5">
              <div className="flex items-center gap-2 pb-3 border-b border-slate-800 text-xs font-bold uppercase tracking-wider text-emerald-400">
                <CheckCircle className="h-4 w-4" />
                3. Actionable Remediation Guidance
              </div>
              <ul className="mt-3.5 space-y-2 text-xs text-slate-300">
                {analysisResult.recommendedRemediation.map((rem, idx) => (
                  <li key={idx} className="flex items-start gap-2.5 rounded-lg bg-emerald-950/10 p-2.5 border border-emerald-900/20">
                    <span className="flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-emerald-500/20 text-emerald-400 font-bold text-[10px]">
                      ✓
                    </span>
                    <span className="leading-relaxed text-slate-200">{rem}</span>
                  </li>
                ))}
              </ul>
            </div>

            {/* Card 4: Validation & Retest Steps */}
            <div className="glass-card rounded-xl border border-slate-800 p-5">
              <div className="flex items-center gap-2 pb-3 border-b border-slate-800 text-xs font-bold uppercase tracking-wider text-purple-400">
                <Code2 className="h-4 w-4" />
                4. Validation & Retest Verification Steps
              </div>
              <div className="mt-3.5 space-y-2 text-xs font-mono">
                {analysisResult.validationSteps.map((val, idx) => (
                  <div key={idx} className="flex items-start gap-2.5 rounded-lg bg-slate-950 p-2.5 border border-slate-800 text-slate-300">
                    <span className="text-purple-400 font-bold shrink-0">{idx + 1}.</span>
                    <span className="leading-relaxed">{val}</span>
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* Technical Summary Bar */}
          <div className="glass-card rounded-xl border border-slate-800 p-4">
            <span className="text-[10px] font-bold uppercase tracking-wider text-slate-400 block mb-1">
              Concise Executive Security Summary
            </span>
            <p className="text-xs text-slate-300 leading-relaxed font-mono bg-slate-950 p-3 rounded-lg border border-slate-800">
              {analysisResult.technicalSummary}
            </p>
          </div>
        </div>
      ) : (
        <div className="glass-card rounded-xl border border-dashed border-slate-800 p-12 text-center">
          <Bot className="h-10 w-10 text-purple-400 mx-auto mb-3" />
          <h3 className="text-sm font-semibold text-white">AI Security Assistant Ready</h3>
          <p className="text-xs text-slate-400 mt-1 max-w-md mx-auto">
            Select a registered finding from the dropdown or click one of the quick presets to generate plain-language explanations and patch blueprints.
          </p>
        </div>
      )}
    </div>
  );
};
