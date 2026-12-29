# ML & Vector Search Decision Record (`ML_VECTOR_DECISION.md`)

**Date:** 2026-12-14  
**Branch:** `audit/complete-repair`

## 1. Decision Summary

Comparing the approved ThreatNexus specifications (`README.md`, `THREATNEXUS_FINAL_VERIFICATION_REPORT.md`, `docs/api/INTEGRATION_MAP.md`, and the 16-route / 36-endpoint contract) against the codebase (`backend/app/services/{risk_engine,correlation_engine,mitre_engine,ai_orchestrator}.py`), the platform is explicitly designed around **deterministic, explainable cybersecurity mathematics** and **4-dimensional semantic vectors**, rather than opaque trained ML models.

| Capability | Classification | Evidence / Source | Implementation Status |
|---|---|---|---|
| **6-Contributor IOC Risk Scoring** | **REQUIRED (Deterministic Math)** | `README.md`, `backend/app/services/risk_engine.py`, `frontend/src/utils/scoring/riskEngine.js` | Implemented (`C_rep(30) + C_asset(20) + C_corr(20) + C_mal(15) + C_rec(10) + C_mitre(5)`). Must **never** be described as "ML-trained"; UI and docs describe it accurately as deterministic weighted math. |
| **Behavioral Velocity & Correlation (EWMA + IDF + Noisy-OR)** | **REQUIRED (Statistical Math)** | `backend/app/services/correlation_engine.py`, `risk_engine.py` | Implemented (`EWMA` burst Z-score, Laplace-smoothed rarity IDF, lateral fan-out, plane-grouped max-capped Noisy-OR). Deterministic; zero external training data required. |
| **MITRE ATT&CK Technique Mapping** | **REQUIRED (Rule Coverage + 4D Cosine Similarity)** | `backend/app/services/mitre_engine.py`, `frontend/src/utils/scoring/mitreConfidence.js` | Implemented via keyword rule weights $u_r$ + 4D technique embedding cosine similarity ($M_{\text{conf}}$). Meets all kill-chain ordering and confidence breakdown requirements without heavyweight vector DB infrastructure. |
| **Partitioned Multi-Agent AI Orchestrator** | **REQUIRED (Optional LLM API + Deterministic Offline Fallback)** | `backend/app/services/ai_orchestrator.py`, `POST /api/investigation/{id}/orchestrate` | Implemented with 4 single-tool workers (`ReportReader`, `MITREMapper`, `IncidentTriage`, `ForensicNarrative`). Uses deterministic rule/parser synthesis when `GEMINI_API_KEY` / `OPENAI_API_KEY` are unset, clearly tagged `is_synthetic` / mode. |
| **LightGBM / Isolation Forest Classifiers** | **OUT OF SCOPE** | Absent from `backend/app/`, `requirements.txt`, `INTEGRATION_MAP.md`, and `BACKEND_GAPS.md` (`scikit-learn` is only in `requirements.txt`) | Not required by any endpoint or frontend view. Adding synthetic-trained classifiers without real labeled provenance would risk violating §0 Rule 3 ("no invented training data"). |
| **pgvector / FAISS Index** | **OUT OF SCOPE** | `0001_initial_schema.py` uses standard PostgreSQL 16 + JSONB GIN indexes (no `pgvector` extension); `CANONICAL_TECHNIQUES` has ~18–44 techniques | Not needed at current catalog size; in-memory `numpy` cosine similarity in `mitre_engine.py` executes in `<1 ms` with exact parity to `frontend/src/utils/scoring/mitreConfidence.js`. |

## 2. Truthfulness & Naming Guardrails

1. Code, API responses, UI labels, and documentation **MUST NOT** claim that ThreatNexus runs "trained ML models" or "pgvector RAG".
2. All scoring endpoints (`POST /api/analytics/risk-evaluate`, `POST /api/incidents/correlate/{id}`, `POST /api/mitre/map`) and AI orchestration (`POST /api/investigation/{id}/orchestrate`) expose exact formula contributors and execution mode (`deterministic_noisy_or`, `deterministic_cosine_mapper`, or live LLM provider).
3. Future expansion (if real labeled CIC-IDS2017/UNSW-NB15 training pipelines or `pgvector` are introduced later) must include reproducible training scripts, dataset checksum provenance, and schema migrations.
