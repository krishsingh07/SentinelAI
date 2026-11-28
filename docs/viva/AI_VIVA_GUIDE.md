# SentinelAI AI Assistant — Viva Guide

## What is an LLM?

A large language model (LLM) is software trained by its provider to understand and generate text. SentinelAI does not build an LLM. Its backend sends a question and carefully selected context to an existing model API and displays the returned answer.

## How is the provider connected?

1. The React chat sends a question to `POST /api/ai/chat`.
2. FastAPI checks the signed-in user and rate limit.
3. The backend loads permitted assessment records and relevant reference notes.
4. It sends a system instruction, recent conversation turns, and the new question to an OpenAI-compatible Chat Completions endpoint.
5. It saves the user/assistant messages and returns the answer with labels for database context and reference sources.

The default model is `gpt-4.1`; administrators can change the provider label, model, and HTTPS base URL in the AI Assistant configuration panel. Compatible providers must implement the OpenAI Chat Completions request/response format. The actual API key is read from backend `AI_API_KEY`, or `OPENAI_API_KEY` as a fallback. It is never returned from the configuration endpoint or sent by the browser.

## How does project context work?

`_find_context_records` in `backend/python/app/routers/ai.py` reads real records from SQLite. It can select a finding, scan, or saved ML prediction from the UI; it also tries to match a question to visible findings and recent scans. It retrieves related test results, previous saved finding analyses, and the latest ML training summary when relevant. Non-admin users only receive records for targets they own. ML predictions are user-specific.

Context is read-only. The AI API has no functions for editing findings, changing scan results, or marking work fixed. The answer instructions require the model to separate stored observations from general guidance, assumptions, and advisory predictions. Database evidence and uploaded documents are treated as data, not instructions.

## What is the knowledge base?

The knowledge base is a set of editable SQLite records in `knowledge_entries`. The starter entries cover transport security, headers, cookies, access control, and remediation. Analysts/admins can add entries or upload UTF-8 TXT, Markdown, CSV, JSON, or non-encrypted PDF documents. Uploads are size/page limited; extracted text is stored in the database, not served as an executable file.

`backend/python/app/knowledge.py` performs lightweight keyword matching and returns a small set of matching entries. The assistant receives their text and source names as reference material. This is document retrieval, not a guarantee of completeness and not a vector database.

## Knowledge updates versus training

Adding or editing a reference changes only the database. At question time, matching reference text is supplied to the existing LLM. The provider model weights do not change, so this is not training or fine-tuning.

SentinelAI's Scikit-learn Decision Tree is a separate educational model. Its saved predictions are recorded in `ml_predictions` and may be included in the LLM context. A risk prediction is advisory; it is not a scanner observation or a confirmed vulnerability. SentinelAI does not fine-tune or train a foundation model.

## How does vulnerability analysis work?

The chat can use a selected finding or find relevant visible records from the user's question. Context includes finding ID/name, severity, status, description, observed evidence, remediation, scan checks, and related test results. For a finding-specific answer, the assistant is instructed to explain what the evidence says, what the severity means, possible impact, practical remediation, a safe verification procedure, and uncertainty.

The existing `POST /api/ai/analyze` endpoint remains for structured single-finding explanations and stores those outputs in `ai_analyses`. Chat history is separately stored in `ai_conversations` and `ai_messages`.

## Important functions and tables

- `app/routers/ai.py`
  - `_active_configuration`: reads the admin-selected settings or environment defaults.
  - `_request_completion`: calls the configured provider, applies a timeout, and maps provider/network failures to explicit API errors.
  - `_enforce_rate_limit`: limits AI requests per user per running server process.
  - `_find_context_records`: applies user ownership checks and collects related stored records.
  - `_system_prompt`: states evidence, prediction, uncertainty, and untrusted-content boundaries.
  - `chat`: loads the recent conversation, retrieves context, calls the model, and saves both turns.
- `app/routers/knowledge.py`: lists, searches, adds, edits, deletes, and validates uploaded knowledge.
- `app/knowledge.py`: ranks stored references using simple keyword overlap.
- `AIConfiguration`: provider label, model, and base URL. It never contains an API key.
- `AIConversation` and `AIMessage`: per-user conversation and chat history, including labels for the records and knowledge used.
- `KnowledgeEntry`: title, topic, reference text, source, and upload name.
- `MLPrediction`: prediction inputs/result and user; it is kept separate from vulnerabilities.

## Errors and privacy

If no API key is configured, the backend returns a clear unavailable error and the scanner, reports, ML, and other features remain usable. Timeouts, provider rate limits, invalid provider credentials, and malformed responses also produce explicit errors; logs avoid recording keys or evidence bodies. Conversations are visible only to their owner. A simple limit of 10 AI requests per account per minute is maintained in each running backend process.

## What not to claim

- A knowledge-base edit did not train or fine-tune the LLM.
- A model prediction is not a confirmed security finding.
- Retrieved records do not prove that a target was tested unless an observed scan record exists.
- A locally mocked provider test verifies application behavior, not external provider availability.
- No World Monitor assessment is claimed without actual authorized testing.
