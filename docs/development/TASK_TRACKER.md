# SentinelAI Task Tracker

| ID | Task | Status | Evidence / remaining work |
|---|---|---|---|
| P1 | Organize frontend, legacy backend, and Python backend | Done | Source is grouped under `frontend/`, `backend/node/`, and `backend/python/`. |
| P2 | Wire primary application pages to FastAPI | Done | Active sidebar pages are linked in `frontend/src/App.tsx`; Vite proxies `/api` to FastAPI. |
| P3 | Add persistent models, auth, role checks, and migrations | Done | SQLAlchemy models, Alembic revisions, auth/target routes, and local admin bootstrap are implemented. |
| P4 | Implement safe authorized passive scanning | Done | HEAD-only checks, validated/pinned destinations, no redirects, authorization gate, and local HTTP server tests. |
| P5 | Add findings, test cases, status changes, and retest history | Done | Stored findings, seeded test cases, scan retests, and persisted outcomes are available. Role test cases document backend policy and do not test third-party authorization. |
| P6 | Add dashboard, metrics, and baseline summary | Done with limitation | Values come from stored records; zero denominators return N/A. Baseline/proposed summaries are activity counts only, not a comparative effectiveness study. |
| P7 | Add optional AI explanations | Done | Backend-only OpenAI integration, constrained finding context, response validation, and no-key error. |
| P8 | Add educational Decision Tree training and predictions | Done | Synthetic CSV, seeded split, accuracy/confusion matrix, Joblib save/load, prediction, and training history. |
| P9 | Add per-target PDF/CSV reports | Done | Exports include target-scoped persisted findings, evidence, methodology, metrics, and limitations; regression tests added. |
| P10 | Update setup, limitations, and viva documentation | Done | README and traceability docs reflect the FastAPI implementation and known gaps. |
| AI1 | Add persistent AI conversations and context-aware chat | Done | Per-user conversations/messages, follow-up context, relevant owned records, clear/history APIs, loading/error handling, copy and Markdown display. |
| AI2 | Add provider/model configuration and safe provider calls | Done | OpenAI-compatible Chat Completions adapter; admin changes provider label/model/HTTPS base URL; secret stays in backend environment; timeout and rate-limit errors are explicit. |
| AI3 | Add searchable knowledge management and file ingestion | Done | SQLite knowledge entries, keyword retrieval, edit/delete, UTF-8 text formats and bounded PDF extraction; documents do not train the model. |
| AI4 | Connect saved ML predictions to AI context | Done | Predictions are persisted per user and can be selected in assistant context; shown as advisory, separate from findings. |
| AI5 | Add AI viva and integration documentation | Done | `docs/viva/AI_VIVA_GUIDE.md`, backend README, root README, and `.env.example` updated. |
| V1 | Frontend production build | Done | `npm run build` succeeds. Output warns about a large bundle and an ineffective dynamic import; neither blocks the build. |
| V2 | Backend tests | Done | `npm test`: 27 passed; provider success/error behavior is mocked, and no live provider key was configured. |
| V3 | Frontend lint | Done with existing warnings | `npm run lint` exits successfully; warnings occur in legacy files, not the updated Sidebar. |
| V4 | Local startup smoke test | Done | Fresh Alembic upgrade, FastAPI health endpoint, Vite app, and AI page were verified with a temporary SQLite database; the database is removed after validation. |
| N1 | Browser walkthrough of all sidebar pages | In progress | Earlier route smoke checks remain; AI chat rendered, reported missing provider credentials clearly, and its knowledge entry add/remove flow succeeded. Full target-to-report interaction and form/filter/download checks remain. |
| N2 | Expand role-boundary and cross-user isolation tests | Pending | Add endpoint-level tests for each mutation and resource ownership check. |
| N3 | Frontend component/browser tests | Pending | No UI test runner is currently configured. Add only if required by the course or next development stage. |
| N4 | FastAPI deployment migration | Out of scope | Vercel still targets legacy Express; deployment is not migrated or claimed complete. |
