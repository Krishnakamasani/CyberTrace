"""Partitioned Multi-Agent AI Orchestrator with Deterministic Offline Fallback."""

from __future__ import annotations

import io
import logging
from dataclasses import dataclass
from typing import Any

import httpx
from pypdf import PdfReader

from app.config import settings
from app.services.correlation_engine import compute_noisy_or
from app.services.ioc_engine import detect_iocs_in_text
from app.services.mitre_engine import map_text_to_techniques

logger = logging.getLogger(__name__)


@dataclass
class WorkerResult:
    """Output from a single-tool partitioned AI worker."""

    worker: str
    mode: str
    is_synthetic: bool
    output: dict[str, Any]


class ReportReaderWorker:
    """Single-tool worker: extracts text (PDF/plaintext) and normalizes IOCs."""

    name = "ReportReader"

    def run(self, *, text: str = "", pdf_bytes: bytes | None = None) -> WorkerResult:
        extracted_text = text.strip()
        page_count = 0
        if pdf_bytes:
            reader = PdfReader(io.BytesIO(pdf_bytes))
            page_count = len(reader.pages)
            pages_text = [(page.extract_text() or "") for page in reader.pages[:50]]
            extracted_text = "\n".join(pages_text).strip()

        iocs = [item.to_dict() for item in detect_iocs_in_text(extracted_text)]
        return WorkerResult(
            worker=self.name,
            mode="deterministic_parser",
            is_synthetic=False,
            output={
                "page_count": page_count,
                "char_count": len(extracted_text),
                "ioc_count": len(iocs),
                "iocs": iocs,
                "excerpt": extracted_text[:400],
            },
        )


class MITREMapperWorker:
    """Single-tool worker: maps telemetry & advisories to kill-chain MITRE techniques."""

    name = "MITREMapper"

    def run(
        self,
        *,
        text: str,
        context_vector: list[float] | None = None,
    ) -> WorkerResult:
        techniques = map_text_to_techniques(text, context_vector=context_vector)
        return WorkerResult(
            worker=self.name,
            mode="deterministic_cosine_mapper",
            is_synthetic=False,
            output={
                "technique_count": len(techniques),
                "techniques": techniques,
            },
        )


class IncidentTriageWorker:
    """Single-tool worker: evaluates Noisy-OR corroboration and priority recommendation."""

    name = "IncidentTriage"

    def run(
        self,
        *,
        signals: list[dict[str, Any]],
        max_asset_criticality: float = 1.0,
        ioc_risk_score: int = 0,
    ) -> WorkerResult:
        noisy_or = compute_noisy_or(signals)
        combined = max(float(ioc_risk_score), noisy_or["score"])
        if combined >= 75 and max_asset_criticality >= 1.5:
            priority = 1
            verdict = "CRITICAL — Immediate triage and simulated containment recommended"
        elif combined >= 75:
            priority = 2
            verdict = "HIGH — Multi-plane corroboration crossed incident threshold"
        elif combined >= 50:
            priority = 2
            verdict = "HIGH — Escalate for analyst investigation"
        elif combined >= 25:
            priority = 3
            verdict = "MEDIUM — Monitor and enrich indicator context"
        else:
            priority = 4
            verdict = "LOW — Log telemetry for baseline trending"

        return WorkerResult(
            worker=self.name,
            mode="deterministic_noisy_or",
            is_synthetic=False,
            output={
                "priority": priority,
                "combined_score": round(combined, 2),
                "noisy_or": noisy_or,
                "verdict": verdict,
            },
        )


class ForensicNarrativeWorker:
    """Single-tool worker: builds structured forensic narrative with optional LLM enhancement."""

    name = "ForensicNarrative"

    async def _call_gemini(self, prompt: str) -> str | None:
        if not settings.gemini_api_key:
            return None
        url = "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent"
        headers = {"x-goog-api-key": settings.gemini_api_key, "Content-Type": "application/json"}
        body = {"contents": [{"parts": [{"text": prompt}]}]}
        async with httpx.AsyncClient(timeout=settings.collector_timeout_seconds) as client:
            resp = await client.post(url, headers=headers, json=body)
            resp.raise_for_status()
            data = resp.json()
        return data["candidates"][0]["content"]["parts"][0]["text"]

    async def _call_openai(self, prompt: str) -> str | None:
        if not settings.openai_api_key:
            return None
        url = "https://api.openai.com/v1/chat/completions"
        headers = {
            "Authorization": f"Bearer {settings.openai_api_key}",
            "Content-Type": "application/json",
        }
        body = {
            "model": "gpt-4o-mini",
            "messages": [
                {"role": "system", "content": "You are a concise SOC forensic analyst."},
                {"role": "user", "content": prompt},
            ],
            "temperature": 0.2,
        }
        async with httpx.AsyncClient(timeout=settings.collector_timeout_seconds) as client:
            resp = await client.post(url, headers=headers, json=body)
            resp.raise_for_status()
            data = resp.json()
        return data["choices"][0]["message"]["content"]

    async def run(self, *, context: dict[str, Any]) -> WorkerResult:
        inc_id = context.get("incident_id", "INC-UNKNOWN")
        title = context.get("title", "Security Incident")
        iocs = context.get("iocs", [])
        assets = context.get("assets", [])
        techniques = context.get("techniques", [])
        evidence = context.get("evidence", [])
        triage = context.get("triage", {})

        deterministic_summary = (
            f"[{inc_id}] {title}: Correlated {len(iocs)} IOC(s) across "
            f"{len(assets)} asset(s) and {len(techniques)} MITRE ATT&CK technique(s) "
            f"with {len(evidence)} verified forensic artifact(s). "
            f"Triage assessment: {triage.get('verdict', 'Pending')}."
        )

        prompt = (
            "Summarize this verified SOC investigation context in 3 concise sentences "
            "without inventing any indicators or hosts:\n"
            f"Incident: {inc_id} - {title}\n"
            f"IOCs: {iocs}\nAssets: {assets}\nTechniques: {techniques}\n"
            f"Evidence count: {len(evidence)}\nTriage: {triage.get('verdict')}"
        )

        for provider_name, caller in (
            ("gemini", self._call_gemini),
            ("openai", self._call_openai),
        ):
            try:
                llm_text = await caller(prompt)
                if llm_text:
                    return WorkerResult(
                        worker=self.name,
                        mode=f"llm_{provider_name}",
                        is_synthetic=False,
                        output={"narrative": llm_text.strip(), "fallback_summary": deterministic_summary},
                    )
            except Exception as exc:
                logger.warning("%s narrative call failed (%s); using offline fallback.", provider_name, exc)

        return WorkerResult(
            worker=self.name,
            mode="deterministic_fallback",
            is_synthetic=True,
            output={
                "label": "SIMULATED AI / DETERMINISTIC FALLBACK",
                "narrative": deterministic_summary,
                "recommended_next": context.get(
                    "recommended_next",
                    "Preserve chain-of-custody artifacts and review simulated containment playbooks.",
                ),
            },
        )


async def orchestrate_investigation(
    *,
    incident_id: str,
    title: str,
    narrative_input: str,
    signals: list[dict[str, Any]],
    ioc_risk_score: int = 0,
    max_asset_criticality: float = 1.0,
    assets: list[str] | None = None,
    evidence: list[str] | None = None,
    pdf_bytes: bytes | None = None,
) -> dict[str, Any]:
    """Run the 4 partitioned single-tool workers in pipeline order."""
    reader_res = ReportReaderWorker().run(text=narrative_input, pdf_bytes=pdf_bytes)
    combined_text = f"{title}\n{narrative_input}\n{reader_res.output.get('excerpt', '')}"
    mitre_res = MITREMapperWorker().run(text=combined_text)
    triage_res = IncidentTriageWorker().run(
        signals=signals,
        max_asset_criticality=max_asset_criticality,
        ioc_risk_score=ioc_risk_score,
    )
    narrative_res = await ForensicNarrativeWorker().run(
        context={
            "incident_id": incident_id,
            "title": title,
            "iocs": [i["normalized_value"] for i in reader_res.output["iocs"]],
            "assets": assets or [],
            "techniques": [t["technique_id"] for t in mitre_res.output["techniques"]],
            "evidence": evidence or [],
            "triage": triage_res.output,
        }
    )

    return {
        "incident_id": incident_id,
        "workers": {
            "report_reader": reader_res.output,
            "mitre_mapper": mitre_res.output,
            "incident_triage": triage_res.output,
            "forensic_narrative": narrative_res.output,
        },
        "ai_mode": narrative_res.mode,
        "is_synthetic": narrative_res.is_synthetic,
    }
