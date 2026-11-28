# SentinelAI — AI-Powered Web Application Security Assessment Platform

**SentinelAI** is a college-level demonstration project for safe, authorised security configuration checks. It combines a React/Vite frontend with a FastAPI/SQLAlchemy backend, SQLite persistence, role checks, a passive HTTP scanner, repeatable test cases, findings, an educational Decision Tree model, optional provider-backed AI analysis, and report exports.

---

> **Implementation status:** This is an educational prototype, not a production assessment platform. Use the FastAPI-backed pages linked in the sidebar. Older frontend components and the Express backend remain as legacy code and may contain mock/demo behavior. Seeded targets, findings, or reports are not evidence of a real assessment. See [requirements traceability](./docs/project/REQUIREMENTS_TRACEABILITY.md) for current scope and [task tracker](./docs/development/TASK_TRACKER.md) for remaining work.
>
> The React pages linked from the sidebar use the FastAPI APIs. The Express backend and older local-storage pages remain in the repository as legacy code; Vercel deployment still uses the Express entry points and has not been migrated. Seeded records and synthetic ML examples are not proof of testing a live application. No World Monitor assessment is claimed.

## 🛡️ Key Features

### Implemented modules

- Database-backed dashboard, severity chart, recent scans, quality metrics, and scanner-only/proposed workflow counts.
- Target registration with a defined scope; live scans require an administrator-recorded authorization reference. Seeded demo targets can be selected for simulated checks only.
- A one-request passive scanner that uses HEAD, pins connections to validated DNS addresses, blocks private/reserved destinations except loopback lab addresses, does not follow redirects, and stores observed headers/findings. Demo selections reuse clearly labeled fixtures and make no network request.
- Finding filters and status updates (`open`, `fixed`, `false_positive`, `needs_review`).
- Seeded scanner and role-policy test cases with persisted execution history and reruns.
- An eight-feature Decision Tree using measurable scanner observations, stratified 80:20 evaluation (accuracy, macro precision/recall/F1 and confusion matrix), Joblib persistence, feature importance, and separate advisory predictions. See the [ML implementation guide](./docs/project/ML_README.md).
- A conversational, database-context-aware AI analyst with saved follow-ups, a searchable SQLite knowledge base, PDF/text reference upload, and an admin-configurable OpenAI-compatible provider. Without a backend key it returns an explicit unavailable response; it does not fabricate an AI result.
- Per-target PDF and CSV exports with stored findings, evidence, scope, limitations, and sample-size-aware rates.
- Account registration/login, password hashing, bearer tokens, server-side role checks, and admin bootstrap.

The scanner intentionally makes no requests to guessed sensitive paths and does not perform exploitation, brute force, or destructive checks.

---

## Environment and setup

Copy [.env.example](.env.example) to a local `.env` file before starting the app.

Required backend values:
- `JWT_SECRET`: replace the placeholder with a random value at least 32 characters long.
- `DATABASE_URL`: SQLAlchemy URL; default is SQLite at `backend/python/sentinel_fastapi.db`.
- `CORS_ORIGIN`: comma-separated local frontend origins.

Optional values:
- `AI_API_KEY`: generic provider key; `OPENAI_API_KEY` remains the OpenAI-compatible fallback. `GEMINI_API_KEY` selects Gemini automatically when `AI_PROVIDER` is unset. Keep provider keys only in the repository-root `.env`.
- `AI_PROVIDER`: defaults to `gemini` when `GEMINI_API_KEY` is set and no provider is specified; otherwise defaults to `openai_compatible`.
- `AI_MODEL`: overrides the provider's default model; administrators can change the model and HTTPS API base URL on the AI Assistant page.
- `AI_BASE_URL`: overrides the provider's default API endpoint. Admin-saved database configuration takes precedence over environment defaults.
- Gemini uses Google's OpenAI-compatible Chat Completions endpoint `https://generativelanguage.googleapis.com/v1beta/openai` and defaults to `gemini-3.1-flash-lite`. `GEMINI_MODEL` can override that model.
- `DEFAULT_ADMIN_EMAIL` and `DEFAULT_ADMIN_PASSWORD`: if both are set, bootstraps the local admin on startup (password must be at least 12 characters). Configure these to authorize targets and create Viewer accounts.
- `DEMO_ACCOUNT_ENABLED=true`, `DEMO_ACCOUNT_EMAIL`, and `DEMO_ACCOUNT_PASSWORD`: optionally create a local `security_analyst` demo account at startup. Existing accounts are never modified. Keep this disabled outside a local demo and use a strong password outside local testing.
- `DEMO_AUTO_LOGIN_ENABLED=true`: allows the frontend to request a real JWT for the configured demo account from loopback only. This is optional and should remain disabled outside a local demo.
- `DEMO_DATA_ENABLED=true`: seeds clearly labelled simulated records once at startup and enables reset controls. Demo records have explicit `is_demo` markers; live scans remain separately marked.

For the API, create and activate a Python environment, install backend requirements, and set `JWT_SECRET` in `.env`. To run live scans or scanner test cases, also configure `DEFAULT_ADMIN_EMAIL` and a strong `DEFAULT_ADMIN_PASSWORD` in `.env`, restart the backend, sign in as that administrator, and record an authorization reference for the target under Targets. New targets and simulated demo targets remain pending; selecting a demo target runs fixtures only and does not grant live scan permission.

```powershell
cd backend\python
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
cd ..\..
if (!(Test-Path .env)) { Copy-Item .env.example .env }
# Set JWT_SECRET to a unique random value of at least 32 characters.
npm install
npm run dev
```

Run `npm run dev` from the repository root. Its backend launcher uses `backend\python\.venv` directly, applies pending Alembic migrations to the configured database, and starts FastAPI alongside Vite; it does not depend on the terminal's active Python or `PATH`. The frontend sends `/api` requests through Vite's proxy to `http://127.0.0.1:8000`. An optional direct API URL belongs in `frontend/.env.local` (see `frontend/.env.example`), not the repository-root `.env`. For a populated local presentation demo, set `DEMO_ACCOUNT_ENABLED=true`, `DEMO_DATA_ENABLED=true`, and `DEMO_AUTO_LOGIN_ENABLED=true` in the repository-root `.env`, then set `VITE_DEMO_AUTO_LOGIN=true` in `frontend/.env.local` and restart `npm run dev`. The demo login uses a normal backend-issued JWT; it is restricted to loopback. Demo records are clearly identified and can be hidden or reset from the profile menu. Demo targets start pending and are never scanned automatically; selecting one in Passive Scanner returns simulated fixtures and sends no network request. This does not authorize live scanning. To authorize targets, configure the admin bootstrap values before startup and sign in as that administrator. FastAPI docs are at `http://localhost:8000/docs`.

The currently active API does not include Vercel deployment support. Do not deploy the legacy Express Vercel entry points as if they were the FastAPI service.

---

## 🛠️ Technology Stack

| Layer | Technologies |
|---|---|
| **Frontend Framework** | React 19, TypeScript, Vite 8 |
| **Styling & Theme** | Tailwind CSS (Dark Navy Cybersecurity SaaS Theme) |
| **Icons & UI** | Lucide React, Framer Motion |
| **Charts & Metrics** | Recharts |
| **HTTP & API Layer** | Axios |
| **PDF reporting** | ReportLab (FastAPI); jsPDF packages are retained for legacy frontend code |
| **Backend & database** | FastAPI, SQLAlchemy 2, SQLite, Alembic |
| **Machine learning** | scikit-learn Decision Tree, pandas, NumPy, Joblib |

---

## 📁 Project Structure

```
c:\SentinalAI_project_ai\
├── frontend\
│   ├── public\                     # Static assets
│   ├── src\                        # React app, components, pages, and services
│   └── index.html
├── backend\
│   ├── node\                       # Legacy Express backend
│   └── python\
│       ├── app\                    # FastAPI, models, API routers, scanner, ML
│       ├── alembic\                # Versioned database migrations
│       ├── dataset\                # Synthetic labelled CSV used by the ML model
│       ├── tests\                  # API and scanner tests
│       └── trained_models\         # Locally saved Joblib model
├── api\                            # Vercel API entry points
├── docs\
│   ├── development\                # Development plan and task tracker
│   ├── project\                     # ML guide and requirements traceability
│   └── viva\                        # AI viva guide
├── package.json
├── vite.config.ts
├── tailwind.config.js
├── tsconfig.app.json
├── tsconfig.json
└── vercel.json
```

---

## 🚀 Running the Project

### Prerequisites
- Python 3.11+
- Node.js (v20+)
- npm (v9+)

### Installation
```bash
npm install
```

### Development Server
```bash
npm run dev
```
The application will start at `http://localhost:5173/` (or `http://localhost:5174/` if 5173 is occupied). In development demo mode, the root route opens the dashboard directly; use the profile menu to sign in or sign out. Set `VITE_DEMO_MODE=false` in `frontend/.env.local` to require login again. Backend API authentication remains enabled.

### Production Build
```bash
npm run build
npm run preview
```

---

## Testing

With the Python virtual environment active:

```powershell
cd backend\python
python -m pytest -q
```

From the repository root, the same backend suite can also be run with `npm test`; it uses `backend\python\.venv` and prints setup instructions if that environment is missing.

The scanner tests use a local controlled HTTP server and do not assess external sites. ML tests retrain the model from the included educational dataset.

## Important limitations

- A recorded authorization reference is entered by the operator; the application does not independently verify the permission document.
- Live scanning is available only after an administrator records permission. Requests are pinned to public DNS addresses, redirects are not followed, and network addresses classified non-public are blocked. Localhost is available for lab testing. Selecting a demo target runs simulated fixtures only and sends no network request.
- The scanner performs a single HEAD request to the registered URL; it cannot test authentication or role separation inside third-party applications.
- The RBAC test cases exercise the backend's role policy; they are not a full test of an external monitoring application.
- AI requires `GEMINI_API_KEY`, `AI_API_KEY`, or `OPENAI_API_KEY` in the repository-root `.env`. Without a provider key, AI requests return an explicit configuration error; non-AI features continue to work.
- The knowledge base uses straightforward keyword matching over up to 500 SQLite entries; it is not vector search, model training, fine-tuning, or a guarantee that every relevant document is retrieved. Uploads accept UTF-8 TXT/Markdown/CSV/JSON and non-encrypted PDFs up to 2 MB; extracted text is limited to 100,000 characters and treated as untrusted reference data.
- AI API requests are limited to 10 per account per minute per running backend process. Conversations are private to the signed-in user; context retrieval checks target ownership.
- The Decision Tree dataset is synthetic and small; observed test accuracy is illustrative only.
- Findings and metrics reflect records saved in this database; N/A is shown for empty rate denominators.
- Production-grade deployment, upload-based evidence, long-term audit retention, and FastAPI/Vercel integration remain out of scope.

## Viva guide

### Explain the modules

1. **Frontend** — `frontend/src/App.tsx` defines navigation and page routes. API requests are centralized in `frontend/src/services/apiClient.ts`; pages render dashboard, targets, scans, findings, AI, test cases, ML training, reports, and settings.
2. **FastAPI** — `backend/python/app/main.py` creates the app, configures CORS, registers routers, checks database health, and optionally bootstraps an administrator. Each file in `app/routers/` implements one API feature.
3. **Database** — `app/models.py` defines SQLAlchemy tables for users, targets, scans, findings, test history, AI conversations/messages/analyses/configuration, knowledge entries, ML predictions/training history, and revoked tokens. Alembic files in `backend/python/alembic/versions/` create and update the schema.
4. **Authentication and roles** — `app/security.py` hashes passwords and validates/revokes bearer tokens. Routes enforce permissions on the server; registering a normal account does not grant administrator access.
5. **Scanner** — `app/scanner/passive.py` validates a target, resolves and pins permitted addresses, sends one HEAD request without following redirects, and checks response headers/cookies. `analyze_headers` turns observed configuration into explainable check results. No exploitation is attempted.
6. **Test cases and findings** — scan results and finding statuses are persisted. Scanner retests write `test_results`; role-policy examples document allowed roles. A test result records what the code observed, not proof about an external app's internal authorization.
7. **Metrics and reports** — `app/routers/analytics.py` and `reports.py` calculate rates from stored test and review records. An empty denominator returns N/A. Baseline/proposed summaries reuse the same stored scanner findings, so they are activity summaries, not evidence that one method is more effective.
8. **AI** — `app/routers/ai.py` selects records visible to the signed-in user, adds recent chat turns and retrieved reference notes, then calls the configured OpenAI-compatible model. Conversations and referenced context labels are stored. `app/routers/knowledge.py` validates and manages reference text; `app/knowledge.py` does small keyword-ranked retrieval. Keys are read only from backend environment variables. Knowledge updates do not train or fine-tune the LLM.
9. **Machine learning** — `app/ml/training.py` loads the small synthetic CSV, validates labels and unique binary feature rows, performs a seeded stratified 80:20 split, measures accuracy and macro precision/recall/F1 with a confusion matrix, saves the model and metadata with Joblib, and predicts only when all eight relevant observations are known. Scanner findings and severities remain separate. See the [ML implementation guide](./docs/project/ML_README.md); the small dataset's metrics are not proof of real-world effectiveness.

### Demonstration workflow

1. Start the API and frontend and register an analyst.
2. Register a localhost lab target with a narrow scope.
3. Sign in as the bootstrapped administrator and record the lab authorization reference.
4. Run the passive scan; review its observed checks and created findings.
5. Rerun a matching scanner test case and inspect its stored history.
6. Update finding status and review metrics and PDF/CSV reports.
7. Retrain the educational ML model, make a prediction, then select that saved prediction in the AI context control. Configure an AI model and backend API key, test the provider, ask a question, and send a follow-up.

See the [AI viva guide](./docs/viva/AI_VIVA_GUIDE.md) for a focused beginner-friendly explanation of the AI integration.

For a two-person presentation, one student can explain the UI, safe scan workflow, findings, and reports; the other can explain API/database/auth, test history/metrics, AI boundaries, and the synthetic ML pipeline.
