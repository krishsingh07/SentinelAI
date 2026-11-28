# SentinelAI FastAPI Backend

The active development backend is FastAPI with SQLAlchemy and Alembic. It serves authentication, authorized target scanning, findings, test history, ML, reports, and the conversational AI APIs. The Express service in `backend/node/` is legacy and is not started by `npm run dev`.

## Run from the repository root

1. Copy `.env.example` to `.env`.
2. Set `JWT_SECRET` to a random value at least 32 characters long.
3. Optionally set `AI_API_KEY` (or `OPENAI_API_KEY`) and `DEFAULT_ADMIN_EMAIL` / `DEFAULT_ADMIN_PASSWORD`.
4. From the repository root, run `python -m venv backend\python\.venv` and `backend\python\.venv\Scripts\python.exe -m pip install -r backend\python\requirements-dev.txt`.
5. From the repository root, run `npm install` and `npm run dev`. The backend launcher uses that virtual environment directly, applies pending Alembic migrations, and starts FastAPI plus Vite.

The API is at `http://127.0.0.1:8000`; OpenAPI docs are at `/docs`.

The project-specific Decision Tree, scanner features, synthetic dataset, label rubric, evaluation, and advisory boundaries are documented in [ML_README.md](../../docs/project/ML_README.md).

The live scanner's 17-header advisory model is stored at `models/sentinelai_model.pkl`; its supplied 2,500-row source dataset is retained at `dataset/sentinelai_dataset_clean.csv` for reference. It loads during FastAPI startup and makes a separate advisory prediction for live scans using the actual response headers. The dataset is not used to retrain the artifact automatically.

To install the Python dependencies, start the app, and run the focused integration tests from the repository root:

```powershell
.\backend\python\.venv\Scripts\python.exe -m pip install -r backend\python\requirements-dev.txt
npm run dev
```

In another terminal:

```powershell
Set-Location backend\python
.\.venv\Scripts\python.exe -m pytest -q tests\test_sentinel_model_integration.py tests\test_scan_api.py
```

## AI API

- `POST /api/ai/chat`: persist a user conversation, retrieve authorized assessment context and matching knowledge, call the configured OpenAI-compatible provider, and save both turns.
- `GET /api/ai/conversations` and `GET /api/ai/conversations/{id}/messages`: list/read the current user's conversations.
- `DELETE /api/ai/conversations/{id}`: clear one owned conversation.
- `GET/PATCH /api/ai/config`: read safe provider settings; administrators may update provider label, model, and HTTPS base URL. API keys stay in backend environment variables.
- `POST /api/ai/test`: send a non-persisted test prompt through the configured provider.
- `POST /api/ai/analyze`: keep the existing structured single-finding analysis API.
- `/api/ai/knowledge`: search/list and manage reference entries; `/upload` accepts UTF-8 TXT, Markdown, CSV, JSON, and non-encrypted PDF within documented size limits.
- `POST /api/ml/predict` now stores each prediction in `ml_predictions`; the AI may include the current user's prediction as advisory context.
- Authorized scans run ML feature extraction from observed checks and save a separate advisory prediction only when all required features are observable and the model loads successfully.

Knowledge retrieval is keyword-based and simple to inspect. Updating knowledge does not train or fine-tune the language model. Missing keys, provider failures, and rate limits return explicit errors; non-AI features do not depend on AI availability.

Run backend tests from this directory:

```powershell
.\.venv\Scripts\python.exe -m pytest -q tests
```
