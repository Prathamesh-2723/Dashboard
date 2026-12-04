"""
backend package
=============================================================================
Explainable AI Network Security SOC — Production Offline-First Backend
Modules:
  - database.py       : Persistent SQLite storage (windows, sessions, audit logs, settings, model registry)
  - pcap_parser.py    : Pure-Python binary PCAP/PCAPNG parser & 30s behavioral flow feature extractor
  - ml_engine.py      : Gradient-boosted classifier training, LOSO CV, calibration, drift & inference
  - explainer.py      : Local SHAP-style attribution, plain-English diagnostics & counterfactual search
  - evasion_engine.py : Real adversarial perturbation simulator & Spearman explanation stability
  - rag_engine.py     : Offline TF-IDF RAG retrieval grounded in MITRE ATT&CK with empirical verification
  - security.py       : HMAC-SHA256 signed bearer tokens & FastAPI RBAC dependencies
  - schemas.py        : Pydantic v2 request/response schemas
  - main.py           : FastAPI REST API application (/api/v1/*)
=============================================================================
"""
