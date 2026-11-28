# SentinelAI Development Plan

## Goal

Build a small, explainable college project for authorized, passive security configuration assessments. The application must report only observations actually stored by its scanner, identify educational/demo data, and never claim that World Monitor or another external application was tested without authorized execution.

## Project layout and stack

- `frontend/`: React, Vite, TypeScript, Tailwind, API-connected pages.
- `backend/python/`: FastAPI, SQLAlchemy, SQLite, Alembic, passive scanner, AI and ML modules.
- `backend/node/` and `api/`: legacy Express/Vercel implementation; not the active development backend.

## Delivery status

1. **Workspace organization and navigation — implemented.** The active React app is in `frontend/`; FastAPI backend files are grouped under `backend/python/`.
2. **Persistent API foundation — implemented.** SQLAlchemy models, migrations, auth, role checks, scoped targets, health endpoint, and API routes are in place.
3. **Safe scanner — implemented.** The scanner is limited to one HEAD request at the registered URL; it validates and pins addresses, blocks non-public external destinations, does not follow redirects, and stores observed configuration checks.
4. **Assessment workflow — implemented with limits.** Scans and findings persist; findings have a status workflow; scanner tests and role-policy examples have persisted histories. The role examples check the application's policy helper, not authorization behavior inside a third-party app.
5. **Dashboard, metrics, and baseline — implemented with limits.** Dashboard figures come from persisted records. Empty metric denominators return N/A. Baseline and proposed counts describe activity from the same stored scans; they do not establish comparative effectiveness.
6. **AI assistant — implemented when configured.** The active chat stores user-owned conversations, retrieves authorized assessment records and keyword-matched SQLite knowledge, supports admin-configured OpenAI-compatible provider/model settings, and keeps API keys in backend environment variables. Provider errors are explicit; no knowledge edits are described as LLM training.
7. **Educational ML — implemented.** A synthetic labelled CSV trains a seeded Decision Tree; the API records training history and predicts using the saved model. Its metrics are not evidence of real-world performance.
8. **Knowledge base and AI history — implemented with limits.** SQLite stores editable text references and extracted text from supported documents. Keyword matching selects references. The Decision Tree's user-owned predictions are stored separately and may be included in AI context. No vector store or LLM fine-tuning is used.
9. **Reports and documentation — implemented with limits.** Per-target PDF and CSV exports include persisted finding data, evidence, methodology, caveats, and observed-data metrics. The root README and [AI_VIVA_GUIDE.md](../viva/AI_VIVA_GUIDE.md) document setup and the AI design.
10. **Verification — completed for this change.** All 22 backend tests pass, including mocked provider behavior, ownership/context, knowledge CRUD/upload, and AI configuration checks. Alembic upgrades a fresh database through the latest revision; the frontend TypeScript/Vite production build passes; lint exits successfully with unrelated legacy warnings. A browser smoke test confirmed the assistant, knowledge add/remove flow, and clear missing-provider message. No live provider key was available, so external connectivity is not claimed.

## Remaining work

- Exercise each sidebar workflow through a browser with a fresh database and an administrator account.
- Add role-boundary tests for every mutating API route and test cross-user resource isolation.
- Consider frontend component tests and deployment work only if required by the course; legacy Vercel/Express deployment is not FastAPI deployment.
- Keep synthetic examples and legacy demo content clearly separated from actual observations.

## Safety and evidence rules

- A target remains pending until an administrator records an authorization reference and scope.
- An authorization reference is an operator-entered label; the application does not verify the underlying permission document.
- Never infer or claim that a target, including World Monitor, has been assessed from seeded data or a successful build.
- Do not add exploitation, brute-force, destructive, or unauthorised testing.
- Treat the small synthetic ML dataset and any calculated score as educational and advisory.
- Treat retrieved evidence and uploaded documents as untrusted reference data, not prompt instructions.
- Never include provider secrets in frontend code or API responses; AI remains optional for all non-AI features.
