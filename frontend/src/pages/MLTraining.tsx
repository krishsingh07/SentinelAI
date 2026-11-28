import { useEffect, useState } from 'react';
import { BrainCircuit, RotateCcw } from 'lucide-react';
import { apiClient } from '../services/apiClient';
import { getApiErrorMessage } from '../services/apiErrors';
import { authService } from '../services/authService';
import { ErrorPanel, PageHeading } from './ApiDashboard';

interface ModelStatus {
  trained: boolean;
  status: string;
  trainingSamples?: number | null;
  testingSamples?: number | null;
  datasetSize?: number | null;
  datasetSource?: string;
  accuracy?: number | null;
  precision?: number | null;
  recall?: number | null;
  f1Score?: number | null;
  featureImportance?: Record<string, number> | null;
  message?: string | null;
}

interface HeaderModelStatus {
  status: string;
  algorithm: string;
  artifact: string;
  datasetFilename: string;
  datasetSize: number;
  featureCount: number;
}

interface SandboxPrediction {
  predictedRisk: string;
}

const featureNames = [
  ['httpsEnabled', 'HTTPS enabled'],
  ['cspEnabled', 'Content-Security-Policy'],
  ['hstsEnabled', 'HSTS'],
  ['xFrameOptionsEnabled', 'X-Frame-Options or CSP frame-ancestors'],
  ['xContentTypeOptionsEnabled', 'X-Content-Type-Options'],
  ['secureCookieEnabled', 'Secure cookie'],
  ['httponlyCookieEnabled', 'HttpOnly cookie'],
  ['samesiteCookieEnabled', 'SameSite cookie'],
] as const;
type FeatureKey = typeof featureNames[number][0];
type Features = Record<FeatureKey, boolean | null>;

const defaultFeatures: Features = {
  httpsEnabled: null,
  cspEnabled: null,
  hstsEnabled: null,
  xFrameOptionsEnabled: null,
  xContentTypeOptionsEnabled: null,
  secureCookieEnabled: null,
  httponlyCookieEnabled: null,
  samesiteCookieEnabled: null,
};

export function MLTraining() {
  const [model, setModel] = useState<ModelStatus | null>(null);
  const [headerModel, setHeaderModel] = useState<HeaderModelStatus | null>(null);
  const [features, setFeatures] = useState<Features>(defaultFeatures);
  const [prediction, setPrediction] = useState<SandboxPrediction | null>(null);
  const [error, setError] = useState('');
  const [busyAction, setBusyAction] = useState<'train' | 'predict' | null>(null);

  const loadStatus = async () => {
    const [statusResponse, headerModelResponse] = await Promise.all([
      apiClient.get<ModelStatus>('/api/ml/status'),
      apiClient.get<HeaderModelStatus>('/api/ml/header-model/status'),
    ]);
    setModel(statusResponse.data);
    setHeaderModel(headerModelResponse.data);
  };

  useEffect(() => {
    loadStatus().catch((cause: unknown) => setError(getApiErrorMessage(cause)));
  }, []);

  const hasUnobservedFeature = Object.values(features).some((value) => value === null);
  const observedFeatureCount = Object.values(features).filter((value) => value !== null).length;
  const canTrain = ['admin', 'security_analyst'].includes(authService.getCurrentUser()?.role || '');

  const retrain = async () => {
    setBusyAction('train');
    setError('');
    try {
      await apiClient.post<ModelStatus>('/api/ml/train');
      await loadStatus();
    } catch (cause) {
      setError(getApiErrorMessage(cause));
    } finally {
      setBusyAction(null);
    }
  };

  const predict = async () => {
    setBusyAction('predict');
    setError('');
    setPrediction(null);
    try {
      const response = await apiClient.post<SandboxPrediction>('/api/ml/predict', features);
      setPrediction(response.data);
    } catch (cause) {
      setError(getApiErrorMessage(cause));
    } finally {
      setBusyAction(null);
    }
  };

  return (
    <div className="space-y-5">
      <PageHeading
        title="Machine Learning Models"
        description="Live header advisory and an interactive educational risk sandbox"
      />

      {error && <ErrorPanel message={error} />}

      <div className="rounded-lg border border-slate-700/70 bg-slate-900/50 px-4 py-3 text-xs text-slate-300">
        ML predictions are advisory only. They do not create, confirm, or change deterministic scanner findings.
      </div>

      <section aria-labelledby="live-model-heading" className="rounded-xl border border-violet-500/30 bg-slate-900/70 p-5">
        <div className="flex items-center gap-2">
          <BrainCircuit className="h-5 w-5 text-violet-300" />
          <h2 id="live-model-heading" className="font-semibold text-white">Live Header Advisory Model</h2>
        </div>
        <p className="mt-1 text-xs text-slate-400">
          Pre-trained Scikit-learn DecisionTreeClassifier automatically evaluates HTTP response header posture during scans.
        </p>
        {headerModel ? (
          <>
            <div className="mt-4 grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
              <Summary label="Dataset rows" value={headerModel.datasetSize} />
              <Summary label="HTTP features" value={headerModel.featureCount} />
              <Summary label="Algorithm" value={headerModel.algorithm || 'DecisionTreeClassifier'} />
              <Summary label="Status" value={headerModel.status === 'ready' ? 'Ready' : headerModel.status} />
            </div>
            <p className="mt-3 text-[11px] text-slate-500 font-mono">
              {headerModel.artifact} · {headerModel.datasetFilename}
            </p>
          </>
        ) : (
          <p className="mt-3 text-sm text-slate-400">Loading live model metadata…</p>
        )}
      </section>

      <section aria-labelledby="sandbox-heading" className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
        <div className="mb-4 flex items-center gap-2">
          <BrainCircuit className="h-5 w-5 text-cyan-300" />
          <div>
            <h2 id="sandbox-heading" className="font-semibold text-white">SentinelRisk Classifier & Advisory Simulator</h2>
            <p className="text-xs text-slate-400">Interactive educational risk model and what-if simulation sandbox.</p>
          </div>
        </div>

        <div className="grid gap-4 xl:grid-cols-2">
          <section className="rounded-lg border border-slate-800 bg-slate-950/60 p-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h3 className="text-sm font-semibold text-white">SentinelRisk Classifier Latest Metrics</h3>
                <p className="mt-1 text-[11px] text-slate-500">
                  {model?.datasetSource || 'Synthetic, manually labelled educational examples'}
                </p>
              </div>
              <button
                onClick={retrain}
                disabled={busyAction !== null || !canTrain}
                className="inline-flex items-center gap-2 rounded-lg bg-violet-600 px-3 py-2 text-xs font-medium text-white hover:bg-violet-500 disabled:opacity-50"
              >
                <RotateCcw className="h-3.5 w-3.5" />
                {busyAction === 'train' ? 'Training…' : 'Retrain model'}
              </button>
            </div>

            {model?.trained ? (
              <>
                <div className="mt-4 grid gap-2 sm:grid-cols-2">
                  <Summary label="Dataset rows" value={model.datasetSize ?? '—'} />
                  <Summary label="Train / test" value={`${model.trainingSamples ?? '—'} / ${model.testingSamples ?? '—'}`} />
                  <Summary label="Accuracy" value={formatMetric(model.accuracy)} />
                  <Summary
                    label="Precision / Recall / F1"
                    value={`${formatMetric(model.precision)} / ${formatMetric(model.recall)} / ${formatMetric(model.f1Score)}`}
                  />
                </div>

                {model.featureImportance && (
                  <div className="mt-4">
                    <h4 className="mb-3 text-xs font-semibold text-slate-200">Feature Importance</h4>
                    <div className="space-y-2.5">
                      {Object.entries(model.featureImportance)
                        .sort(([, left], [, right]) => right - left)
                        .map(([name, value]) => (
                          <div key={name} className="grid grid-cols-[minmax(8rem,1fr)_2fr_2.5rem] items-center gap-2 text-[11px]">
                            <span className="truncate text-slate-300">{formatFeatureName(name)}</span>
                            <div className="h-2 rounded-full bg-slate-800">
                              <div
                                className="h-2 rounded-full bg-violet-400"
                                style={{ width: `${Math.min(100, Math.max(0, value * 100))}%` }}
                              />
                            </div>
                            <span className="text-right text-slate-400">{(value * 100).toFixed(1)}%</span>
                          </div>
                        ))}
                    </div>
                  </div>
                )}
              </>
            ) : (
              <p className="mt-4 text-sm text-slate-400">
                {model?.message || 'Loading educational model metrics…'}
              </p>
            )}

            {!canTrain && (
              <p className="mt-3 text-[11px] text-amber-200">
                Only administrators and security analysts can retrain this model.
              </p>
            )}
          </section>

          <section className="rounded-lg border border-slate-800 bg-slate-950/60 p-4">
            <h3 className="text-sm font-semibold text-white">Interactive Advisory Risk Prediction Simulator</h3>
            <p className="mt-1 text-[11px] text-slate-400">
              Set each of the 8 observed security controls to Present or Missing to simulate advisory risk level.
            </p>
            <div className="mt-3 grid gap-2 sm:grid-cols-2">
              {featureNames.map(([key, label]) => (
                <label key={key} className="rounded-md bg-slate-900/80 p-2.5 text-xs text-slate-200">
                  <span className="mb-1.5 block min-h-8">{label}</span>
                  <select
                    value={features[key] === null ? '' : features[key] ? 'present' : 'missing'}
                    onChange={(event) => {
                      const value = event.target.value;
                      setFeatures({ ...features, [key]: value === '' ? null : value === 'present' });
                      setPrediction(null);
                    }}
                    className="w-full rounded border border-slate-700 bg-slate-950 p-2 text-xs"
                  >
                    <option value="">Not observed</option>
                    <option value="present">Present</option>
                    <option value="missing">Missing</option>
                  </select>
                </label>
              ))}
            </div>
            <div className="mt-3 flex flex-wrap items-center gap-3">
              <button
                onClick={predict}
                disabled={busyAction !== null || !model?.trained || hasUnobservedFeature}
                className="rounded-lg bg-blue-600 px-4 py-2 text-xs font-medium text-white hover:bg-blue-500 disabled:opacity-50"
              >
                {busyAction === 'predict' ? 'Predicting…' : 'Predict risk category'}
              </button>
              {model?.trained && hasUnobservedFeature && (
                <span className="text-[11px] text-amber-200">
                  {observedFeatureCount} of {featureNames.length} controls selected
                </span>
              )}
            </div>

            {prediction && (
              <div
                role="status"
                className={`mt-3 flex flex-wrap items-center justify-between gap-3 rounded-lg border px-4 py-3 ${
                  prediction.predictedRisk === 'High Risk'
                    ? 'border-rose-500/30 bg-rose-500/10'
                    : prediction.predictedRisk === 'Medium Risk'
                    ? 'border-amber-500/30 bg-amber-500/10'
                    : 'border-emerald-500/30 bg-emerald-500/10'
                }`}
              >
                <span className="text-xs text-slate-300">Latest sandbox prediction</span>
                <span
                  className={`rounded-full px-3 py-1 text-xs font-bold ${
                    prediction.predictedRisk === 'High Risk'
                      ? 'bg-rose-500/20 text-rose-200'
                      : prediction.predictedRisk === 'Medium Risk'
                      ? 'bg-amber-500/20 text-amber-200'
                      : 'bg-emerald-500/20 text-emerald-200'
                  }`}
                >
                  {prediction.predictedRisk}
                </span>
              </div>
            )}
          </section>
        </div>
      </section>
    </div>
  );
}

function Summary({ label, value }: { label: string; value: string | number }) {
  return (
    <div className="rounded-lg bg-slate-900 px-3 py-2.5">
      <p className="text-[11px] text-slate-400">{label}</p>
      <p className="mt-1 text-lg font-semibold text-white">{value}</p>
    </div>
  );
}

function formatMetric(value: number | null | undefined) {
  return value == null ? '—' : `${(value * 100).toFixed(1)}%`;
}

function formatFeatureName(value: string) {
  const labels: Record<string, string> = {
    https_enabled: 'HTTPS',
    csp_enabled: 'Content-Security-Policy',
    hsts_enabled: 'HSTS',
    x_frame_options_enabled: 'X-Frame-Options / CSP frame-ancestors',
    x_content_type_options_enabled: 'X-Content-Type-Options',
    secure_cookie_enabled: 'Secure cookie',
    httponly_cookie_enabled: 'HttpOnly cookie',
    samesite_cookie_enabled: 'SameSite cookie',
  };
  return labels[value] || value.replaceAll('_', ' ').replace(/\b\w/g, (letter) => letter.toUpperCase());
}
