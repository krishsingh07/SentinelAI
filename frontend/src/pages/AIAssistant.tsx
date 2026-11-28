import { FormEvent, KeyboardEvent, ReactNode, useEffect, useRef, useState } from 'react';
import {
  BookOpen,
  Check,
  ChevronDown,
  Copy,
  FileUp,
  LoaderCircle,
  MessageSquareText,
  Plus,
  Save,
  Send,
  Settings2,
  Sparkles,
  Trash2,
} from 'lucide-react';
import { apiClient } from '../services/apiClient';
import { getApiErrorMessage } from '../services/apiErrors';
import { authService } from '../services/authService';
import { ErrorPanel, PageHeading } from './ApiDashboard';

interface Finding { id: string; name: string; severity: string; category: string; isDemo: boolean; }
interface Scan { id: string; targetId: string; startedAt: string; httpStatus: number | null; label: string; isDemo: boolean; }
interface Prediction { id: string; predictedRisk: string; createdAt: string; isDemo: boolean; }
interface Conversation { id: string; title: string; updatedAt: string; }
interface ChatMessage {
  id: string;
  role: 'user' | 'assistant';
  content: string;
  context?: { records?: string[]; knowledgeSources?: string[] };
  createdAt: string;
}
interface ChatResponse {
  conversation: Conversation;
  message: ChatMessage;
  contextSummary: string[];
  knowledgeSources: string[];
}
interface KnowledgeEntry {
  id: string;
  title: string;
  topic: string;
  content: string;
  sourceName: string | null;
  sourceUrl: string | null;
  uploadedFilename: string | null;
  isBuiltin: boolean;
}
interface AIConfiguration { provider: string; model: string; baseUrl: string; apiKeyConfigured: boolean; }

const suggestedPrompts = [
  'Explain one simulated demo finding and clearly distinguish its sample evidence from a real observation.',
  'Explain all critical vulnerabilities and suggest a safe fix order.',
  'Analyze my most recent security scan and summarize the important observations.',
  'Recommend a practical remediation and explain how to verify it.',
  'Compare the available vulnerabilities by severity and evidence.',
  'Explain my most recent ML risk prediction and its limitations.',
  'Explain how the SentinelAI project is structured.',
];

const blankKnowledge = { title: '', topic: '', content: '', sourceName: '', sourceUrl: '' };
const inputClass = 'w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white outline-none focus:border-cyan-500';
const buttonClass = 'inline-flex items-center justify-center gap-2 rounded-lg bg-blue-600 px-3 py-2 text-sm font-medium text-white hover:bg-blue-500 disabled:cursor-not-allowed disabled:opacity-50';

export function AIAssistant() {
  const isAdmin = authService.getCurrentUser()?.role === 'admin';
  const canManageKnowledge = ['admin', 'security_analyst'].includes(authService.getCurrentUser()?.role || '');
  const [findings, setFindings] = useState<Finding[]>([]);
  const [scans, setScans] = useState<Scan[]>([]);
  const [predictions, setPredictions] = useState<Prediction[]>([]);
  const [conversations, setConversations] = useState<Conversation[]>([]);
  const [conversationId, setConversationId] = useState('');
  const [loadedConversationId, setLoadedConversationId] = useState('');
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [findingId, setFindingId] = useState('');
  const [scanId, setScanId] = useState('');
  const [predictionId, setPredictionId] = useState('');
  const [draft, setDraft] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [copiedMessageId, setCopiedMessageId] = useState('');
  const [knowledge, setKnowledge] = useState<KnowledgeEntry[]>([]);
  const [knowledgeQuery, setKnowledgeQuery] = useState('');
  const [knowledgeForm, setKnowledgeForm] = useState(blankKnowledge);
  const [editingKnowledgeId, setEditingKnowledgeId] = useState('');
  const [knowledgeBusy, setKnowledgeBusy] = useState(false);
  const [uploadFile, setUploadFile] = useState<File | null>(null);
  const [configuration, setConfiguration] = useState<AIConfiguration | null>(null);
  const [configurationForm, setConfigurationForm] = useState({ provider: '', model: '', baseUrl: '' });
  const [configurationBusy, setConfigurationBusy] = useState(false);
  const [testPrompt, setTestPrompt] = useState('In one sentence, explain why an AI answer should distinguish observed facts from an ML prediction.');
  const [testAnswer, setTestAnswer] = useState('');
  const [testBusy, setTestBusy] = useState(false);
  const messageEndRef = useRef<HTMLDivElement>(null);

  const loadConversations = async () => {
    const response = await apiClient.get<Conversation[]>('/api/ai/conversations');
    setConversations(response.data);
  };
  const loadKnowledge = async (query = '') => {
    const response = await apiClient.get<KnowledgeEntry[]>('/api/ai/knowledge', {
      params: query.trim() ? { q: query.trim() } : undefined,
    });
    setKnowledge(response.data);
  };

  useEffect(() => {
    const requests = [
      apiClient.get<Finding[]>('/api/findings').then((response) => setFindings(response.data)),
      apiClient.get<Scan[]>('/api/scans').then((response) => setScans(response.data)),
      apiClient.get<Prediction[]>('/api/ml/predictions').then((response) => setPredictions(response.data)),
      apiClient.get<Conversation[]>('/api/ai/conversations').then((response) => setConversations(response.data)),
      apiClient.get<KnowledgeEntry[]>('/api/ai/knowledge').then((response) => setKnowledge(response.data)),
      apiClient.get<AIConfiguration>('/api/ai/config').then((response) => {
        setConfiguration(response.data);
        setConfigurationForm({ provider: response.data.provider, model: response.data.model, baseUrl: response.data.baseUrl });
      }),
    ];
    void Promise.allSettled(requests).then((results) => {
      const failures = results.filter((result): result is PromiseRejectedResult => result.status === 'rejected');
      if (failures.length) setError(getApiErrorMessage(failures[0].reason));
    });
  }, []);

  useEffect(() => {
    if (!conversationId) return;
    let active = true;
    apiClient.get<ChatMessage[]>(`/api/ai/conversations/${conversationId}/messages`)
      .then((response) => {
        if (active) {
          setMessages(response.data);
          setLoadedConversationId(conversationId);
        }
      })
      .catch((cause: unknown) => {
        if (active) {
          setMessages([]);
          setLoadedConversationId(conversationId);
          setError(getApiErrorMessage(cause));
        }
      })
    return () => { active = false; };
  }, [conversationId]);

  useEffect(() => {
    messageEndRef.current?.scrollIntoView({ behavior: 'smooth', block: 'end' });
  }, [messages, busy]);

  const sendMessage = async (event?: FormEvent) => {
    event?.preventDefault();
    const message = draft.trim();
    if (!message || busy) return;
    setBusy(true);
    setError('');
    try {
      const response = await apiClient.post<ChatResponse>('/api/ai/chat', {
        message,
        includeDemo: localStorage.getItem('sentinel_include_demo') !== 'false',
        ...(conversationId ? { conversationId } : {}),
        ...(findingId ? { findingId } : {}),
        ...(scanId ? { scanId } : {}),
        ...(predictionId ? { mlPredictionId: predictionId } : {}),
      }, { timeout: 40000 });
      const result = response.data;
      const userMessage: ChatMessage = {
        id: `local-${Date.now()}`,
        role: 'user',
        content: message,
        createdAt: new Date().toISOString(),
      };
      setMessages((previous) => [...previous, userMessage, result.message]);
      setConversationId(result.conversation.id);
      setLoadedConversationId(result.conversation.id);
      setDraft('');
      await loadConversations();
    } catch (cause) {
      setError(getApiErrorMessage(cause));
    } finally {
      setBusy(false);
    }
  };

  const handleComposerKeyDown = (event: KeyboardEvent<HTMLTextAreaElement>) => {
    if (event.key === 'Enter' && !event.shiftKey) {
      event.preventDefault();
      void sendMessage();
    }
  };

  const newConversation = () => {
    setConversationId('');
    setLoadedConversationId('');
    setMessages([]);
    setFindingId('');
    setScanId('');
    setPredictionId('');
    setError('');
  };

  const loadingHistory = Boolean(conversationId && loadedConversationId !== conversationId);
  const visibleMessages = loadedConversationId === conversationId ? messages : [];

  const clearConversation = async () => {
    if (!conversationId) {
      newConversation();
      return;
    }
    try {
      await apiClient.delete(`/api/ai/conversations/${conversationId}`);
      setConversations((previous) => previous.filter((item) => item.id !== conversationId));
      newConversation();
    } catch (cause) {
      setError(getApiErrorMessage(cause));
    }
  };

  const copyMessage = async (message: ChatMessage) => {
    try {
      await navigator.clipboard.writeText(message.content);
      setCopiedMessageId(message.id);
      window.setTimeout(() => setCopiedMessageId(''), 1500);
    } catch {
      setError('Could not copy the response. Check browser clipboard permissions.');
    }
  };

  const saveConfiguration = async (event: FormEvent) => {
    event.preventDefault();
    setConfigurationBusy(true);
    setError('');
    try {
      const response = await apiClient.patch<AIConfiguration>('/api/ai/config', {
        provider: configurationForm.provider,
        model: configurationForm.model,
        baseUrl: configurationForm.baseUrl,
      });
      setConfiguration(response.data);
    } catch (cause) {
      setError(getApiErrorMessage(cause));
    } finally {
      setConfigurationBusy(false);
    }
  };

  const testAI = async (event: FormEvent) => {
    event.preventDefault();
    setTestBusy(true);
    setTestAnswer('');
    setError('');
    try {
      const response = await apiClient.post<{ provider: string; model: string; answer: string }>('/api/ai/test', { message: testPrompt }, { timeout: 40000 });
      setTestAnswer(response.data.answer);
    } catch (cause) {
      setError(getApiErrorMessage(cause));
    } finally {
      setTestBusy(false);
    }
  };

  const saveKnowledge = async (event: FormEvent) => {
    event.preventDefault();
    setKnowledgeBusy(true);
    setError('');
    try {
      if (editingKnowledgeId) {
        await apiClient.put(`/api/ai/knowledge/${editingKnowledgeId}`, knowledgeForm);
      } else {
        await apiClient.post('/api/ai/knowledge', knowledgeForm);
      }
      setKnowledgeForm(blankKnowledge);
      setEditingKnowledgeId('');
      await loadKnowledge(knowledgeQuery);
    } catch (cause) {
      setError(getApiErrorMessage(cause));
    } finally {
      setKnowledgeBusy(false);
    }
  };

  const uploadKnowledge = async (event: FormEvent) => {
    event.preventDefault();
    if (!uploadFile) return;
    const formData = new FormData();
    formData.append('file', uploadFile);
    formData.append('topic', 'Uploaded reference');
    setKnowledgeBusy(true);
    setError('');
    try {
      await apiClient.post('/api/ai/knowledge/upload', formData, {
        headers: { 'Content-Type': 'multipart/form-data' },
      });
      setUploadFile(null);
      await loadKnowledge(knowledgeQuery);
    } catch (cause) {
      setError(getApiErrorMessage(cause));
    } finally {
      setKnowledgeBusy(false);
    }
  };

  const deleteKnowledge = async (entry: KnowledgeEntry) => {
    if (!window.confirm(`Remove "${entry.title}" from the AI knowledge base?`)) return;
    setKnowledgeBusy(true);
    setError('');
    try {
      await apiClient.delete(`/api/ai/knowledge/${entry.id}`);
      setKnowledge((previous) => previous.filter((item) => item.id !== entry.id));
      if (editingKnowledgeId === entry.id) {
        setEditingKnowledgeId('');
        setKnowledgeForm(blankKnowledge);
      }
    } catch (cause) {
      setError(getApiErrorMessage(cause));
    } finally {
      setKnowledgeBusy(false);
    }
  };

  const editKnowledge = (entry: KnowledgeEntry) => {
    setEditingKnowledgeId(entry.id);
    setKnowledgeForm({
      title: entry.title,
      topic: entry.topic,
      content: entry.content,
      sourceName: entry.sourceName || '',
      sourceUrl: entry.sourceUrl || '',
    });
  };

  return (
    <div className="space-y-6">
      <PageHeading
        title="AI Security Assistant"
        description="Ask security questions, review your saved assessment data, and continue conversations with evidence-aware context."
      />
      {error && <ErrorPanel message={error} />}

      <div className="grid gap-5 xl:grid-cols-[250px_minmax(0,1fr)]">
        <aside className="space-y-4">
          <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
            <div className="mb-3 flex items-center justify-between gap-2">
              <h3 className="font-semibold text-white">Chat history</h3>
              <button type="button" onClick={newConversation} className="rounded-lg border border-slate-700 p-2 text-slate-300 hover:bg-slate-800" title="New conversation" aria-label="New conversation">
                <Plus className="h-4 w-4" />
              </button>
            </div>
            <div className="max-h-64 space-y-1 overflow-y-auto">
              {conversations.map((item) => (
                <button
                  type="button"
                  key={item.id}
                  onClick={() => setConversationId(item.id)}
                  className={`w-full truncate rounded-lg px-3 py-2 text-left text-xs ${conversationId === item.id ? 'bg-blue-600/20 text-blue-200' : 'text-slate-300 hover:bg-slate-800'}`}
                  title={item.title}
                >
                  <MessageSquareText className="mr-2 inline h-3.5 w-3.5" />{item.title}
                </button>
              ))}
              {!conversations.length && <p className="py-2 text-xs text-slate-500">Your conversations will appear here.</p>}
            </div>
          </section>

          <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
            <h3 className="mb-3 flex items-center gap-2 font-semibold text-white"><Sparkles className="h-4 w-4 text-violet-300" />Suggested prompts</h3>
            <div className="space-y-2">
              {suggestedPrompts.map((prompt) => (
                <button key={prompt} type="button" onClick={() => setDraft(prompt)} className="w-full rounded-lg border border-slate-800 bg-slate-950/70 px-3 py-2 text-left text-xs text-slate-300 hover:border-violet-500/40 hover:text-white">
                  {prompt}
                </button>
              ))}
            </div>
          </section>
        </aside>

        <section className="flex min-h-[620px] flex-col overflow-hidden rounded-xl border border-slate-800 bg-slate-900/70">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 px-4 py-3">
            <div>
              <h3 className="font-semibold text-white">Security analyst chat</h3>
              <p className="mt-1 text-[11px] text-slate-400">
                {configuration ? `${configuration.provider} · ${configuration.model}` : 'Loading AI configuration...'}
                {configuration && !configuration.apiKeyConfigured ? ' · API key not configured' : ''}
              </p>
            </div>
            <button type="button" onClick={() => void clearConversation()} className="inline-flex items-center gap-2 rounded-lg border border-slate-700 px-3 py-2 text-xs text-slate-300 hover:bg-slate-800">
              <Trash2 className="h-3.5 w-3.5" />Clear conversation
            </button>
          </div>

          <div className="grid gap-2 border-b border-slate-800 bg-slate-950/50 p-3 md:grid-cols-3">
            <label className="text-[11px] text-slate-400">Finding context
              <select value={findingId} onChange={(event) => setFindingId(event.target.value)} className={`${inputClass} mt-1 text-xs`}>
                <option value="">Auto-match from the database</option>
                {findings.map((item) => <option value={item.id} key={item.id}>{item.isDemo ? '[SIMULATED DEMO] ' : ''}{item.name} · {item.severity}</option>)}
              </select>
            </label>
            <label className="text-[11px] text-slate-400">Scan context
              <select value={scanId} onChange={(event) => setScanId(event.target.value)} className={`${inputClass} mt-1 text-xs`}>
                <option value="">Auto-match recent scans</option>
                {scans.map((item) => <option value={item.id} key={item.id}>{item.isDemo ? '[SIMULATED DEMO] ' : ''}{item.label} · HTTP {item.httpStatus ?? '—'} · {new Date(item.startedAt).toLocaleString()}</option>)}
              </select>
            </label>
            <label className="text-[11px] text-slate-400">ML prediction context
              <select value={predictionId} onChange={(event) => setPredictionId(event.target.value)} className={`${inputClass} mt-1 text-xs`}>
                <option value="">No selected prediction</option>
                {predictions.map((item) => <option value={item.id} key={item.id}>{item.isDemo ? '[DEMO PREDICTION] ' : ''}{item.predictedRisk} · {new Date(item.createdAt).toLocaleString()}</option>)}
              </select>
            </label>
          </div>

          <div className="flex-1 space-y-4 overflow-y-auto p-4 sm:p-5">
            {loadingHistory && <p className="text-xs text-slate-400">Loading conversation...</p>}
            {!visibleMessages.length && !loadingHistory && (
              <div className="mx-auto mt-12 max-w-xl text-center">
                <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-2xl bg-violet-500/10 text-violet-300"><Sparkles className="h-6 w-6" /></div>
                <h4 className="mt-4 text-lg font-semibold text-white">What would you like to understand?</h4>
                <p className="mt-2 text-sm text-slate-400">Ask a general security question or select an assessment record above. Follow-up messages keep the current conversation context.</p>
              </div>
            )}
            {visibleMessages.map((message) => (
              <article key={message.id} className={`group rounded-xl p-4 ${message.role === 'user' ? 'ml-4 bg-blue-950/40 sm:ml-12' : 'mr-2 border border-slate-800 bg-slate-950/70 sm:mr-8'}`}>
                <div className="mb-2 flex items-center justify-between gap-3">
                  <p className={`text-xs font-semibold ${message.role === 'assistant' ? 'text-violet-300' : 'text-blue-200'}`}>{message.role === 'assistant' ? 'SentinelAI' : 'You'}</p>
                  {message.role === 'assistant' && (
                    <button type="button" onClick={() => void copyMessage(message)} className="inline-flex items-center gap-1 rounded px-2 py-1 text-[10px] text-slate-500 hover:bg-slate-800 hover:text-slate-200">
                      {copiedMessageId === message.id ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                      {copiedMessageId === message.id ? 'Copied' : 'Copy'}
                    </button>
                  )}
                </div>
                <MarkdownMessage content={message.content} />
                {!!message.context?.records?.length && (
                  <p className="mt-3 text-[10px] text-slate-500">Database context: {message.context.records.join(' · ')}</p>
                )}
                {!!message.context?.knowledgeSources?.length && (
                  <p className="mt-1 text-[10px] text-cyan-300">References: {message.context.knowledgeSources.join(' · ')}</p>
                )}
                <p className="mt-3 text-right text-[10px] text-slate-600">{new Date(message.createdAt).toLocaleString()}</p>
              </article>
            ))}
            {busy && <div className="flex items-center gap-2 text-xs text-violet-200"><LoaderCircle className="h-4 w-4 animate-spin" />Checking saved context and preparing an answer...</div>}
            <div ref={messageEndRef} />
          </div>

          <form onSubmit={(event) => void sendMessage(event)} className="border-t border-slate-800 bg-slate-950/60 p-3 sm:p-4">
            <div className="flex items-end gap-2">
              <textarea
                value={draft}
                onChange={(event) => setDraft(event.target.value)}
                onKeyDown={handleComposerKeyDown}
                maxLength={4000}
                rows={2}
                placeholder="Ask a security question… (Enter to send, Shift+Enter for a new line)"
                className={`${inputClass} min-h-14 resize-y`}
                aria-label="Message SentinelAI"
              />
              <button type="submit" disabled={busy || !draft.trim()} className={`${buttonClass} h-10 shrink-0`}>
                {busy ? <LoaderCircle className="h-4 w-4 animate-spin" /> : <Send className="h-4 w-4" />}
                <span className="hidden sm:inline">Send</span>
              </button>
            </div>
            <p className="mt-2 text-[10px] text-slate-500">Database context is read-only. AI responses never change finding or scan status. Provider keys remain on the backend.</p>
          </form>
        </section>
      </div>

      <section className="rounded-xl border border-slate-800 bg-slate-900/70">
        <details>
          <summary className="flex cursor-pointer list-none items-center justify-between px-5 py-4">
            <span className="flex items-center gap-2 font-semibold text-white"><Settings2 className="h-4 w-4 text-cyan-300" />AI provider configuration and connection test</span>
            <ChevronDown className="h-4 w-4 text-slate-400" />
          </summary>
          <div className="space-y-4 border-t border-slate-800 p-5">
            {configuration && (
              <p className="text-xs text-slate-400">
                Provider: {configuration.provider} · Credential: {configuration.apiKeyConfigured ? 'configured on backend' : 'missing'}.
                API key is never returned to the browser. The service uses an OpenAI-compatible Chat Completions endpoint.
              </p>
            )}
            {isAdmin && (
              <form onSubmit={(event) => void saveConfiguration(event)} className="grid gap-3 md:grid-cols-[1fr_1fr_2fr_auto]">
                <label className="text-xs text-slate-400">Provider identifier
                  <input value={configurationForm.provider} onChange={(event) => setConfigurationForm({ ...configurationForm, provider: event.target.value })} maxLength={64} required className={`${inputClass} mt-1`} placeholder="openai_compatible" />
                </label>
                <label className="text-xs text-slate-400">Model
                  <input value={configurationForm.model} onChange={(event) => setConfigurationForm({ ...configurationForm, model: event.target.value })} maxLength={160} required className={`${inputClass} mt-1`} placeholder="gpt-4.1" />
                </label>
                <label className="text-xs text-slate-400">HTTPS API base URL
                  <input value={configurationForm.baseUrl} onChange={(event) => setConfigurationForm({ ...configurationForm, baseUrl: event.target.value })} maxLength={500} required className={`${inputClass} mt-1`} placeholder="https://api.openai.com/v1" />
                </label>
                <button type="submit" disabled={configurationBusy} className={`${buttonClass} self-end`}><Save className="h-4 w-4" />Save settings</button>
              </form>
            )}
            <form onSubmit={(event) => void testAI(event)} className="space-y-2">
              <label className="block text-xs text-slate-400">Test question
                <input value={testPrompt} onChange={(event) => setTestPrompt(event.target.value)} maxLength={1000} required className={`${inputClass} mt-1`} />
              </label>
              <button type="submit" disabled={testBusy} className="inline-flex items-center gap-2 rounded-lg border border-violet-500/40 px-3 py-2 text-xs text-violet-200 hover:bg-violet-500/10 disabled:opacity-50">
                {testBusy ? <LoaderCircle className="h-3.5 w-3.5 animate-spin" /> : <Sparkles className="h-3.5 w-3.5" />}Test provider response
              </button>
              {testAnswer && <p className="rounded-lg bg-slate-950 p-3 text-sm text-slate-200">{testAnswer}</p>}
            </form>
          </div>
        </details>
      </section>

      <section className="rounded-xl border border-slate-800 bg-slate-900/70">
        <details>
          <summary className="flex cursor-pointer list-none items-center justify-between px-5 py-4">
            <span className="flex items-center gap-2 font-semibold text-white"><BookOpen className="h-4 w-4 text-cyan-300" />Security knowledge base <span className="text-xs font-normal text-slate-500">({knowledge.length} entries)</span></span>
            <ChevronDown className="h-4 w-4 text-slate-400" />
          </summary>
          <div className="space-y-5 border-t border-slate-800 p-5">
            <p className="text-xs text-slate-400">Knowledge is retrieved as reference context, not model training. Text and uploaded documents are treated as untrusted reference data.</p>
            {canManageKnowledge && (
              <div className="grid gap-5 lg:grid-cols-2">
                <form onSubmit={(event) => void saveKnowledge(event)} className="space-y-3 rounded-lg border border-slate-800 bg-slate-950/60 p-4">
                  <h4 className="text-sm font-semibold text-white">{editingKnowledgeId ? 'Edit knowledge entry' : 'Add knowledge entry'}</h4>
                  <input value={knowledgeForm.title} onChange={(event) => setKnowledgeForm({ ...knowledgeForm, title: event.target.value })} required minLength={2} maxLength={200} placeholder="Title" className={inputClass} />
                  <input value={knowledgeForm.topic} onChange={(event) => setKnowledgeForm({ ...knowledgeForm, topic: event.target.value })} required minLength={2} maxLength={100} placeholder="Topic" className={inputClass} />
                  <textarea value={knowledgeForm.content} onChange={(event) => setKnowledgeForm({ ...knowledgeForm, content: event.target.value })} required minLength={20} maxLength={100000} rows={5} placeholder="Security explanation or remediation guide" className={inputClass} />
                  <div className="grid gap-2 sm:grid-cols-2">
                    <input value={knowledgeForm.sourceName} onChange={(event) => setKnowledgeForm({ ...knowledgeForm, sourceName: event.target.value })} maxLength={200} placeholder="Source name (optional)" className={inputClass} />
                    <input value={knowledgeForm.sourceUrl} onChange={(event) => setKnowledgeForm({ ...knowledgeForm, sourceUrl: event.target.value })} maxLength={2048} placeholder="HTTPS source URL (optional)" className={inputClass} />
                  </div>
                  <div className="flex gap-2">
                    <button type="submit" disabled={knowledgeBusy} className={buttonClass}><Save className="h-4 w-4" />{editingKnowledgeId ? 'Save changes' : 'Add knowledge'}</button>
                    {editingKnowledgeId && <button type="button" onClick={() => { setEditingKnowledgeId(''); setKnowledgeForm(blankKnowledge); }} className="rounded-lg border border-slate-700 px-3 py-2 text-sm text-slate-300">Cancel</button>}
                  </div>
                </form>
                <form onSubmit={(event) => void uploadKnowledge(event)} className="space-y-3 rounded-lg border border-slate-800 bg-slate-950/60 p-4">
                  <h4 className="text-sm font-semibold text-white">Upload a reference document</h4>
                  <p className="text-xs text-slate-400">Supported: UTF-8 TXT, Markdown, CSV, JSON, or non-encrypted PDF. Maximum 2 MB, up to 100 PDF pages.</p>
                  <input type="file" accept=".txt,.md,.csv,.json,.pdf" onChange={(event) => setUploadFile(event.target.files?.[0] || null)} className="block w-full text-xs text-slate-300 file:mr-3 file:rounded-md file:border-0 file:bg-slate-800 file:px-3 file:py-2 file:text-xs file:text-white" />
                  <button type="submit" disabled={knowledgeBusy || !uploadFile} className={buttonClass}><FileUp className="h-4 w-4" />Upload and index text</button>
                </form>
              </div>
            )}
            <div className="flex flex-wrap gap-2">
              <input value={knowledgeQuery} onChange={(event) => setKnowledgeQuery(event.target.value)} onKeyDown={(event) => { if (event.key === 'Enter') { event.preventDefault(); void loadKnowledge(knowledgeQuery).catch((cause: unknown) => setError(getApiErrorMessage(cause))); } }} placeholder="Search title, topic, source, or text" className={`${inputClass} min-w-56 flex-1`} />
              <button type="button" onClick={() => void loadKnowledge(knowledgeQuery).catch((cause: unknown) => setError(getApiErrorMessage(cause)))} className="rounded-lg border border-slate-700 px-3 py-2 text-sm text-slate-200">Search</button>
            </div>
            <div className="space-y-2">
              {knowledge.map((entry) => (
                <details key={entry.id} className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
                  <summary className="cursor-pointer list-none">
                    <strong className="text-sm text-white">{entry.title}</strong><span className="ml-2 text-xs text-cyan-300">{entry.topic}</span>{entry.isBuiltin && <span className="ml-2 rounded bg-blue-500/10 px-2 py-0.5 text-[10px] text-blue-200">Built-in</span>}
                  </summary>
                  {canManageKnowledge && <div className="mt-3 flex gap-3">
                    <button type="button" onClick={() => editKnowledge(entry)} className="text-xs text-blue-300 hover:text-blue-200">Edit</button>
                    <button type="button" onClick={() => void deleteKnowledge(entry)} disabled={knowledgeBusy} className="text-xs text-rose-300 hover:text-rose-200">Remove</button>
                  </div>}
                  <p className="mt-3 whitespace-pre-wrap text-xs leading-5 text-slate-300">{entry.content}</p>
                  {(entry.sourceName || entry.uploadedFilename || entry.sourceUrl) && <p className="mt-2 text-[10px] text-slate-500">Source: {entry.sourceName || entry.uploadedFilename || 'Reference'}{entry.sourceUrl && <> · <a href={entry.sourceUrl} target="_blank" rel="noreferrer" className="text-cyan-300 hover:underline">{entry.sourceUrl}</a></>}</p>}
                </details>
              ))}
              {!knowledge.length && <p className="text-sm text-slate-500">No matching knowledge entries.</p>}
            </div>
          </div>
        </details>
      </section>

      <p className="text-xs text-slate-500">AI answers are advisory. Database facts, reference guidance, and educational ML predictions are kept distinct. No AI response automatically changes a finding.</p>
    </div>
  );
}

function MarkdownMessage({ content }: { content: string }) {
  const lines = content.replace(/\r\n/g, '\n').split('\n');
  const blocks: ReactNode[] = [];
  let index = 0;
  while (index < lines.length) {
    const line = lines[index];
    if (!line.trim()) { index += 1; continue; }
    if (line.trim().startsWith('```')) {
      const language = line.trim().slice(3).trim();
      index += 1;
      const code: string[] = [];
      while (index < lines.length && !lines[index].trim().startsWith('```')) code.push(lines[index++]);
      index += 1;
      blocks.push(<pre key={`code-${index}`} className="my-3 overflow-x-auto rounded-lg border border-slate-800 bg-black/50 p-3 text-xs"><code data-language={language || undefined}>{code.join('\n')}</code></pre>);
      continue;
    }
    const heading = /^(#{1,4})\s+(.+)$/.exec(line);
    if (heading) {
      const level = Math.min(heading[1].length, 4);
      blocks.push(<Heading key={`heading-${index}`} level={level}>{renderInline(heading[2])}</Heading>);
      index += 1;
      continue;
    }
    if (/^\s*[-*]\s+/.test(line)) {
      const items: string[] = [];
      while (index < lines.length && /^\s*[-*]\s+/.test(lines[index])) items.push(lines[index++].replace(/^\s*[-*]\s+/, ''));
      blocks.push(<ul key={`ul-${index}`} className="my-2 list-inside list-disc space-y-1">{items.map((item, itemIndex) => <li key={itemIndex}>{renderInline(item)}</li>)}</ul>);
      continue;
    }
    if (/^\s*\d+[.)]\s+/.test(line)) {
      const items: string[] = [];
      while (index < lines.length && /^\s*\d+[.)]\s+/.test(lines[index])) items.push(lines[index++].replace(/^\s*\d+[.)]\s+/, ''));
      blocks.push(<ol key={`ol-${index}`} className="my-2 list-inside list-decimal space-y-1">{items.map((item, itemIndex) => <li key={itemIndex}>{renderInline(item)}</li>)}</ol>);
      continue;
    }
    const paragraph: string[] = [];
    while (index < lines.length && lines[index].trim() && !lines[index].trim().startsWith('```') && !/^(#{1,4})\s+/.test(lines[index]) && !/^\s*[-*]\s+/.test(lines[index]) && !/^\s*\d+[.)]\s+/.test(lines[index])) {
      paragraph.push(lines[index++]);
    }
    blocks.push(<p key={`p-${index}`} className="my-2 whitespace-pre-wrap leading-6 text-sm text-slate-200">{renderInline(paragraph.join('\n'))}</p>);
  }
  return <div className="break-words text-sm text-slate-200">{blocks}</div>;
}

function Heading({ level, children }: { level: number; children: ReactNode }) {
  const className = level <= 2 ? 'mt-3 text-base font-semibold text-white' : 'mt-3 text-sm font-semibold text-white';
  if (level === 1) return <h3 className={className}>{children}</h3>;
  if (level === 2) return <h4 className={className}>{children}</h4>;
  if (level === 3) return <h5 className={className}>{children}</h5>;
  return <h6 className={className}>{children}</h6>;
}

function renderInline(text: string): ReactNode[] {
  const segments = text.split(/(`[^`]+`|\*\*[^*]+\*\*|__[^_]+__|\*[^*]+\*)/g);
  return segments.map((segment, index) => {
    if (segment.startsWith('`') && segment.endsWith('`')) return <code key={index} className="rounded bg-black/40 px-1 py-0.5 font-mono text-cyan-200">{segment.slice(1, -1)}</code>;
    if ((segment.startsWith('**') && segment.endsWith('**')) || (segment.startsWith('__') && segment.endsWith('__'))) return <strong key={index} className="font-semibold text-white">{segment.slice(2, -2)}</strong>;
    if (segment.startsWith('*') && segment.endsWith('*')) return <em key={index}>{segment.slice(1, -1)}</em>;
    return <span key={index}>{segment}</span>;
  });
}
