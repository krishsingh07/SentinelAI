# SentinelRisk Classifier

**Subtitle:** Security Configuration Risk Prediction Engine  
**Model Name:** SentinelRisk Classifier  
**Algorithm:** Decision Tree Classifier (`DecisionTreeClassifier`)  
**Purpose:** Monitoring Web Application Security Risk Classification

## Pre-trained HTTP-header advisory model

The live scanner also uses the supplied `backend/python/models/sentinelai_model.pkl` artifact, a separate `DecisionTreeClassifier` serialized as `{"model": model, "features": feature_cols}`. The retained source dataset is `backend/python/dataset/sentinelai_dataset_clean.csv` (2,500 data rows, with 17 HTTP header columns, a domain column, and `risk_level`). The model loads at FastAPI startup; a missing or invalid artifact prevents startup rather than silently substituting another model.

For each live scan, the model receives the actual response headers from the scanner's single authorized HEAD request. The 17 artifact features are binary: a header is `1` when present with a non-empty value other than `Missing` (case-insensitive), otherwise `0`. `POST /api/predict-risk` accepts either `{"headers": {...}}` or a raw header map and returns `advisory_risk_level` and `class_probabilities`. The separate ML advisory is not a scanner finding, does not create or alter vulnerability findings, and is not generated for simulated demo scans or reconstructed from finding/check names.

The Express service is legacy; when run directly it proxies `/api/predict-risk` to the FastAPI service using `PYTHON_BACKEND_URL` (default `http://127.0.0.1:8000`). The active development launcher starts FastAPI.

## Purpose and limits

The ML module is a small, explainable Decision Tree for classifying the observed security configuration of an authorized monitoring web application as **Low Risk**, **Medium Risk**, or **High Risk**. Its result is an advisory prediction, not a vulnerability finding, scanner severity, or proof that an application is safe.

The scanner remains authoritative for observed checks and findings. An ML prediction never changes a finding or marks anything as fixed. Predicted labels are never added to the training dataset.

## Model and input features

The saved model is a scikit-learn `DecisionTreeClassifier` named **SentinelRisk Classifier**. The rename changes only its display metadata; the saved artifact format, feature schema, training process, and prediction API remain unchanged. Training uses `max_depth=4` and `random_state=42` for a repeatable, college-project-friendly example.

The model uses only configuration indicators that the passive scanner observes from the requested URL and its single HTTP response:

| Model feature | Scanner observation |
|---|---|
| `https_enabled` | Whether the registered scan URL uses HTTPS |
| `csp_enabled` | Whether a Content-Security-Policy response header is present |
| `hsts_enabled` | Whether Strict-Transport-Security is present on an HTTPS response |
| `x_frame_options_enabled` | Whether X-Frame-Options or a CSP `frame-ancestors` directive is present |
| `x_content_type_options_enabled` | Whether X-Content-Type-Options is present |
| `secure_cookie_enabled` | Whether every cookie observed in the response has the Secure attribute |
| `httponly_cookie_enabled` | Whether every cookie observed in the response has the HttpOnly attribute |
| `samesite_cookie_enabled` | Whether every cookie observed in the response has a SameSite attribute |

Unavailable is distinct from absent. For example, HSTS is `null` for an HTTP URL because the scanner evaluates it only on HTTPS responses, and cookie features are `null` when the response sets no cookies. An automatic prediction is skipped if any required feature is unavailable. The scanner still records its observations and findings normally. Manual prediction inputs also offer an explicit “Not observed” value; the API rejects incomplete inputs instead of treating them as false.

The scanner performs one authorized HEAD request and does not follow redirects. Cookie values are not stored. Cookie attribute flags are retained only as Boolean observations.

## Dataset and labels

`backend/python/dataset/security_dataset.csv` contains **30 unique, synthetic, manually labelled educational examples**: 10 examples for each of the three labels. It is not sourced from production scans or a public vulnerability corpus. The labels use a simple teaching rubric based on how many of the eight security configuration controls are present:

- **High Risk:** 0–2 controls present.
- **Medium Risk:** 3–5 controls present.
- **Low Risk:** 6–8 controls present.

This equal-weight control-count rubric is intentionally simple and does not represent a validated security standard, calibrated severity model, or measured vulnerability outcome. Dataset validation checks the required columns, binary values, all three labels, minimum class counts, and duplicate feature rows before training.

## Training and evaluation

The dataset is split with an **80:20 stratified train/test split** and fixed random state `42`. On the current 30-row dataset this yields 24 training rows and 6 held-out test rows (2 per label). Accuracy, macro-averaged precision, recall and F1, and a labelled 3×3 confusion matrix are calculated from those held-out predictions. The reported values are generated by scikit-learn at training time; they are not hardcoded. The final model artifact is then fitted on all approved dataset rows for subsequent predictions. Feature importance is read from that fitted model.

Each successful API retrain saves a Joblib artifact at `backend/python/trained_models/risk_tree.joblib` and records the model name, algorithm, dataset source and size, split sizes, evaluation metrics, confusion matrix, feature names, label mapping, and feature importance. Legacy history rows remain intact; metric fields that were not recorded at the time remain empty rather than being backfilled with invented values.

To train or retrain:

1. Start SentinelAI with `npm run dev`.
2. Open **ML Training** and choose **Retrain model**.
3. Check the returned status, training history, held-out metrics, confusion matrix, and feature-importance values.

The authenticated endpoints are `POST /api/ml/train`, `GET /api/ml/status`, `GET /api/ml/history`, `POST /api/ml/predict`, and `GET /api/ml/predictions`. The training route accepts only the project CSV; no scan predictions are used as labels. `GET /api/ml/header-model/status` reports the separate pre-trained model, its 17 features, and the row count read from the retained header dataset.

## Scanner-to-prediction flow

1. The scanner requests the exact administrator-authorized target URL and records observed checks.
2. Each relevant check includes a structured Boolean observation or `null` when unavailable.
3. Feature extraction combines those observations. If any required feature is unavailable, the scan completes normally and reports that no ML advisory was generated.
4. If all features are observable and the saved model can be loaded, the Decision Tree produces a separate advisory prediction. A prediction record references the scan and target in its metadata.
5. The scanner results and vulnerability records keep their original check status and severity. The dashboard and ML Training page show persisted predictions and their Low/Medium/High counts separately.

If the model file is missing, outdated, or unreadable, a live scan still succeeds; the API reports why the advisory was skipped. Retrain the model to replace an incompatible artifact.

## Reproducibility and interpretation

The fixed dataset, stratified split, and random seed make the educational training run repeatable. Metrics describe only six held-out examples, so one test sample can change a class metric substantially. They should be explained as a demonstration of model evaluation—not as evidence of real-world accuracy or effectiveness.
