# Explainable AI Network Security SOC — Backend Architecture & REST API

An offline-first, CPU-friendly backend built with **FastAPI**, **SQLAlchemy + SQLite**, **scikit-learn (HistGradientBoosting / LightGBM-equivalent)**, **pure-Python binary PCAP/PCAPNG parsing**, **local SHAP-style explainability**, and **TF-IDF MITRE ATT&CK RAG**.

---

## 📂 Backend Modules

| Module | Responsibility |
| :--- | :--- |
| `backend/database.py` | Persistent SQLite store (`data/soc_backend.db`) for `flow_windows`, `ingested_sessions`, `audit_logs`, `soc_settings`, and `model_registry`. |
| `backend/pcap_parser.py` | Pure-Python binary `.pcap` / `.pcapng` parser (Ethernet/VLAN/RawIP → IPv4 → TCP/UDP → passive TLS ClientHello SNI & JA3) + 30s behavioral feature extractor. |
| `backend/ml_engine.py` | GBDT classifier training (`models/classifier.pkl`), session-grouped cross-validation (no window leakage), ROC/calibration/Brier metrics, CPU latency benchmarking, and offline retraining. |
| `backend/explainer.py` | Local additive SHAP-style attributions, global mean \|SHAP\| importance, dynamic plain-English diagnostic synthesis, and model-verified counterfactual flip search. |
| `backend/evasion_engine.py` | Adversarial perturbation simulator (timing jitter, TLS/HTTP header shuffle, SHAP-guided masking) + Spearman rank correlation ($\rho$) explanation stability curves. |
| `backend/rag_engine.py` | Offline TF-IDF cosine-similarity retriever over `data/knowledge_base/mitre_attack_rules.json` with live SQLite session telemetry verification. |
| `backend/security.py` | Stateless HMAC-SHA256 signed JWT Bearer tokens, RBAC dependencies (`get_current_user`, `require_admin`), and GDPR PII IP masking. |
| `backend/main.py` | FastAPI REST API server (`/api/v1/*`) with Swagger UI (`/docs`) and ReDoc (`/redoc`). |

---

## 🚀 Running the Backend API

### Standalone REST API Server
```powershell
uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload
```
- **Swagger UI:** `http://127.0.0.1:8000/docs`
- **ReDoc:** `http://127.0.0.1:8000/redoc`

### Streamlit SOC Dashboard (Integrated Directly with Backend)
```powershell
streamlit run app.py
```
`data_layer.py` has `USE_MOCK = False` enabled by default and calls the real SQLite + PCAP + ML + XAI + RAG backend directly with zero extra setup.

---

## 🔌 REST API Endpoints (`/api/v1`)

| Method | Endpoint | Access | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/health` | Public | Live pipeline health check (DB, active model, RAG KB, reference PCAPs). |
| `POST` | `/api/v1/auth/login` | Public | Authenticates via `auth_db.py` (bcrypt + rate-limit lockout) and issues a signed Bearer token. |
| `POST` | `/api/v1/auth/register` | Public | Submits new account registration into admin approval queue. |
| `GET` | `/api/v1/auth/me` | Authenticated | Returns active user profile. |
| `GET` | `/api/v1/sessions` | Authenticated | Lists sessions with class/uncertainty filtering & role-based IP masking. |
| `GET` | `/api/v1/sessions/{session_id}` | Authenticated | Returns all temporal windows for a session. |
| `GET` | `/api/v1/windows/{window_id}` | Authenticated | Returns full 29+ behavioral telemetry metrics for a single window. |
| `GET` | `/api/v1/pcap/references` | Authenticated | Lists real reference `.pcap` files on disk & ingestion history. |
| `POST` | `/api/v1/pcap/analyze` | Authenticated | Uploads real `.pcap`/`.pcapng`, extracts features, classifies, and persists to SQLite. |
| `POST` | `/api/v1/pcap/analyze-reference` | Authenticated | Runs the real parser & classifier on a reference `.pcap` capture. |
| `GET` | `/api/v1/explain/{window_id}` | Authenticated | Returns local SHAP waterfall, top-5 plain-English sentences, and verified counterfactuals. |
| `GET` | `/api/v1/explain/global/importance` | Authenticated | Returns global mean \|SHAP\| feature ranking. |
| `POST` | `/api/v1/rag/query` | Authenticated | Queries offline MITRE ATT&CK RAG grounded in active session telemetry. |
| `POST` | `/api/v1/evasion/simulate` | **Admin Only** | Runs adversarial perturbation & Spearman explanation stability evaluation. |
| `GET` | `/api/v1/model/metrics` | **Admin Only** | Returns session-grouped CV confusion matrix, ROC, calibration, and benchmarks. |
| `POST` | `/api/v1/model/retrain` | **Admin Only** | Retrains production GBDT model on all SQLite windows & increments version. |
| `GET` | `/api/v1/admin/audit-logs` | **Admin Only** | Returns persistent SQLite SOC audit trail. |
| `GET` / `PATCH` | `/api/v1/admin/settings` | **Admin Only** | Reads or updates persistent uncertainty threshold and PII masking policy. |
| `GET` / `POST` | `/api/v1/admin/users/*` | **Admin Only** | Lists users/pending queue; approves, rejects, or unlocks accounts. |
