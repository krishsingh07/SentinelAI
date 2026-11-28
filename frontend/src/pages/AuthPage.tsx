import React, { useState } from 'react';
import { Navigate, useNavigate } from 'react-router-dom';
import { ArrowRight, LockKeyhole, Moon, Sparkles, Sun } from 'lucide-react';
import { authService } from '../services/authService';
import { SentinelLogo } from '../components/common/SentinelLogo';
import { useTheme } from '../context/ThemeContext';

export const AuthPage: React.FC<{ initialError?: string | null }> = ({ initialError }) => {
  const navigate = useNavigate();
  const { theme, toggleTheme } = useTheme();
  const [mode, setMode] = useState<'login' | 'register'>('login');
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [error, setError] = useState(initialError ?? '');
  const [form, setForm] = useState({
    name: '',
    email: '',
    password: '',
    organization: 'Sentinel Cyber Defense Labs'
  });

  if (authService.isAuthenticated()) {
    return <Navigate to="/" replace />;
  }

  const handleChange = (field: keyof typeof form, value: string) => {
    setForm((prev) => ({ ...prev, [field]: value }));
    setError('');
  };

  const handleSubmit = async (event: React.FormEvent) => {
    event.preventDefault();
    setIsSubmitting(true);
    setError('');

    try {
      if (mode === 'login') {
        await authService.login(form.email.trim(), form.password);
      } else {
        if (!form.name.trim()) {
          setError('Full name is required to create an account.');
          return;
        }

        await authService.register({
          name: form.name.trim(),
          email: form.email.trim(),
          password: form.password,
          organization: form.organization.trim() || 'Sentinel Cyber Defense Labs'
        });

        await authService.login(form.email.trim(), form.password);
      }

      navigate('/');
    } catch (err: any) {
      const responseDetail = err?.response?.data?.detail;
      const message = err?.response?.data?.message
        || (typeof responseDetail === 'string' ? responseDetail : undefined)
        || err?.message
        || 'Authentication request failed.';
      const friendlyMessage = err?.code === 'ERR_NETWORK' || /network error/i.test(message)
        ? 'The SentinelAI backend is unavailable. Start the app with "npm run dev" or make sure the FastAPI server is running on port 8000.'
        : message;
      setError(friendlyMessage);
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <div className="relative flex min-h-screen items-center justify-center bg-sentinel-bg px-4 py-10 text-slate-100">
      <button
        type="button"
        onClick={toggleTheme}
        className="absolute right-4 top-4 rounded-lg border border-slate-800 bg-slate-900 p-2 text-slate-400 hover:text-slate-100"
        aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} mode`}
        title={`Switch to ${theme === 'dark' ? 'light' : 'dark'} mode`}
      >
        {theme === 'dark' ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
      </button>
      <div className="w-full max-w-5xl overflow-hidden rounded-2xl border border-slate-800 bg-slate-950/80 shadow-2xl shadow-slate-950/60">
        <div className="grid lg:grid-cols-2">
          <div className="hidden lg:flex flex-col justify-between bg-sentinel-card p-8">
            <div className="flex items-center justify-center">
              <SentinelLogo className="scale-[0.78]" />
            </div>

            <div className="space-y-5 text-slate-100">
              <div className="inline-flex items-center gap-2 rounded-full border border-slate-700 bg-slate-800 px-3 py-1 text-[10px] font-semibold uppercase tracking-[0.2em] text-blue-300">
                <Sparkles className="h-3.5 w-3.5" />
                Secure Assessments
              </div>
              <h1 className="max-w-sm text-3xl font-bold leading-tight">Assess risk, prioritize action, and protect the attack surface.</h1>
              <p className="max-w-md text-sm text-slate-400">
                Access your authorized assessments, vulnerability inventory, and AI-guided remediation workflows across your environment.
              </p>
            </div>

            <div className="rounded-2xl border border-slate-800 bg-slate-900/50 p-4 backdrop-blur-sm">
              <div className="flex items-center gap-2 text-sm font-semibold text-white">
                <LockKeyhole className="h-4 w-4 text-blue-300" />
                Protected by JWT-based API authentication
              </div>
            </div>
          </div>

          <div className="p-6 sm:p-8">
            <div className="mb-6 flex items-center justify-between">
              <div>
                <p className="text-xs font-semibold uppercase tracking-[0.22em] text-slate-400">Access portal</p>
                <h2 className="mt-2 text-2xl font-bold text-white">
                  {mode === 'login' ? 'Welcome back' : 'Create an account'}
                </h2>
              </div>
              <div className="flex rounded-xl border border-slate-800 bg-slate-900 p-1">
                <button
                  type="button"
                  onClick={() => setMode('login')}
                  className={`rounded-lg px-3 py-1.5 text-xs font-medium transition ${mode === 'login' ? 'bg-blue-600 text-white' : 'text-slate-400 hover:text-white'}`}
                >
                  Sign in
                </button>
                <button
                  type="button"
                  onClick={() => setMode('register')}
                  className={`rounded-lg px-3 py-1.5 text-xs font-medium transition ${mode === 'register' ? 'bg-blue-600 text-white' : 'text-slate-400 hover:text-white'}`}
                >
                  New account
                </button>
              </div>
            </div>

            <form onSubmit={handleSubmit} className="space-y-4">
              {mode === 'register' && (
                <div>
                  <label className="mb-1.5 block text-xs font-semibold uppercase tracking-wider text-slate-400">Full name</label>
                  <input
                    type="text"
                    value={form.name}
                    onChange={(event) => handleChange('name', event.target.value)}
                    className="w-full rounded-xl border border-slate-800 bg-slate-900 px-3 py-2.5 text-sm text-white placeholder-slate-500 focus:border-blue-500 focus:outline-none"
                    placeholder="Alicia Stone"
                    required={mode === 'register'}
                  />
                </div>
              )}

              <div>
                <label className="mb-1.5 block text-xs font-semibold uppercase tracking-wider text-slate-400">Email address</label>
                <input
                  type="email"
                  value={form.email}
                  onChange={(event) => handleChange('email', event.target.value)}
                  className="w-full rounded-xl border border-slate-800 bg-slate-900 px-3 py-2.5 text-sm text-white placeholder-slate-500 focus:border-blue-500 focus:outline-none"
                  placeholder="analyst@company.com"
                  required
                />
              </div>

              {mode === 'register' && (
                <div>
                  <label className="mb-1.5 block text-xs font-semibold uppercase tracking-wider text-slate-400">Organization</label>
                  <input
                    type="text"
                    value={form.organization}
                    onChange={(event) => handleChange('organization', event.target.value)}
                    className="w-full rounded-xl border border-slate-800 bg-slate-900 px-3 py-2.5 text-sm text-white placeholder-slate-500 focus:border-blue-500 focus:outline-none"
                    placeholder="Sentinel Cyber Defense Labs"
                  />
                </div>
              )}

              <div>
                <label className="mb-1.5 block text-xs font-semibold uppercase tracking-wider text-slate-400">Password</label>
                <input
                  type="password"
                  value={form.password}
                  onChange={(event) => handleChange('password', event.target.value)}
                  className="w-full rounded-xl border border-slate-800 bg-slate-900 px-3 py-2.5 text-sm text-white placeholder-slate-500 focus:border-blue-500 focus:outline-none"
                  placeholder={mode === 'login' ? 'Enter your password' : 'Choose a secure password'}
                  minLength={mode === 'register' ? 12 : 1}
                  required
                />
              </div>

              {error && (
                <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-sm text-rose-300">
                  {error}
                </div>
              )}

              <button
                type="submit"
                disabled={isSubmitting}
                className="flex w-full items-center justify-center gap-2 rounded-xl bg-blue-600 px-4 py-3 text-sm font-semibold text-white transition hover:bg-blue-500 disabled:cursor-not-allowed disabled:bg-slate-700"
              >
                {isSubmitting ? 'Please wait...' : mode === 'login' ? 'Sign in to SentinelAI' : 'Create account'}
                {!isSubmitting && <ArrowRight className="h-4 w-4" />}
              </button>
            </form>
          </div>
        </div>
      </div>
    </div>
  );
};

export default AuthPage;
