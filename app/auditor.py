"""Оркестратор гибридного аудита.

Объединяет три слоя:
    1. детерминированный анализатор (:mod:`app.rules`) — источник истины;
    2. LLM-слой (:class:`~app.llm_client.OllamaClient`) — advisory-оценка;
    3. защиту от Prompt Injection: итоговый уровень риска никогда не может
       оказаться ниже уровня, найденного статическим анализатором.

Режим работы — Read-Only Advisory: сервис не подключается к роутеру по
SSH/API и не меняет конфигурацию, только выносит диагностику и CLI-советы.
"""

from __future__ import annotations

import logging
import re
import time
from collections import Counter
from typing import Literal

from .llm_client import OllamaClient, OllamaError
from .ml_checks import run_ml_audit
from .rules import StaticAuditResult, parse_filter_rules, run_static_audit
from .schemas import (
    DISCLAIMER,
    AuditRequest,
    AuditResponse,
    Finding,
    LLMAuditResult,
    OllamaStatus,
    ReadinessResponse,
    RiskLevel,
    RISK_RANK,
    highest_risk,
)

logger = logging.getLogger(__name__)

_SUMMARY_MAX_LEN = 2000
_WORD_RE = re.compile(r"[^a-z0-9]+")


def _normalize_title(title: str) -> str:
    """Нормализовать заголовок finding для дедупликации (LLM vs static)."""
    return _WORD_RE.sub("", title.lower())


class AuditService:
    """Оркестратор: статический слой + LLM + защита от инъекций."""

    def __init__(self, ollama: OllamaClient) -> None:
        self._ollama = ollama
        # Статический движок stateless; «инициализация» — загрузка модуля rules.
        self.static_engine_ready: bool = run_static_audit("smoke").findings is not None

    async def readiness(self) -> ReadinessResponse:
        """Readiness: готовность статического движка + доступность Ollama."""
        available, detail = await self._ollama.ping()
        mode: Literal["llm_ready", "static_fallback"] = (
            "llm_ready" if available else "static_fallback"
        )
        logger.info(
            "readiness: static_ready=%s ollama_available=%s",
            self.static_engine_ready,
            available,
        )
        return ReadinessResponse(
            ready=self.static_engine_ready,
            mode=mode,
            ollama=OllamaStatus(
                available=available,
                base_url=self._ollama.base_url,
                model=self._ollama.model,
                detail=detail,
            ),
        )

    async def audit(self, request: AuditRequest) -> AuditResponse:
        """Выполнить гибридный аудит конфигурации."""
        started = time.perf_counter()
        rules = parse_filter_rules(request.config_text)
        static: StaticAuditResult = run_static_audit(request.config_text, rules=rules)

        # ML layer: Isolation-Forest anomaly detection on the same rules.
        ml = run_ml_audit(rules, counters=request.counters)
        logger.info(
            "ml layer: %d finding(s), risk=%s", len(ml.findings), ml.risk
        )

        llm_result: LLMAuditResult | None = None
        mode: Literal["hybrid_llm", "static_fallback"] = "static_fallback"
        if request.use_llm:
            try:
                llm_result = await self._ollama.audit(request.config_text)
                mode = "hybrid_llm"
            except OllamaError as exc:
                logger.warning(
                    "LLM layer unavailable, using static fallback: %s", exc
                )

        # ML findings are deterministic, so they join the static floor and are
        # deduplicated together with static findings before the LLM is added.
        combined = static.findings + ml.findings
        findings = self._merge_findings(
            self._group_duplicates(combined), llm_result
        )
        overall = self._resolve_risk(static.risk, ml.risk, llm_result)
        summary = self._build_summary(findings, llm_result, mode)
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        logger.info(
            "audit finished: mode=%s risk=%s findings=%d elapsed=%.0fms",
            mode,
            overall,
            len(findings),
            elapsed_ms,
        )
        return AuditResponse(
            overall_risk=overall,
            analysis_mode=mode,
            findings=findings,
            summary=summary,
            disclaimer=DISCLAIMER,
        )

    @staticmethod
    def _group_duplicates(findings: list[Finding]) -> list[Finding]:
        """Схлопнуть findings с одинаковым заголовком и severity в один.

        Статический движок выносит finding на каждое правило: 7 accept'ов
        дают 7 идентичных заголовков «Unconditional accept rule». Для
        читаемости API-ответа такие находки объединяются: в заголовке —
        счётчик, в rule_snippet — список затронутых правил.
        """
        groups: dict[tuple[str, str], list[Finding]] = {}
        order: list[tuple[str, str]] = []
        for f in findings:
            key = (_normalize_title(f.issue_title), f.severity)
            if key not in groups:
                groups[key] = []
                order.append(key)
            groups[key].append(f)

        result: list[Finding] = []
        for key in order:
            group = groups[key]
            if len(group) == 1:
                result.append(group[0])
                continue
            seen: set[str] = set()
            snippets: list[str] = []
            for f in group:
                if f.rule_snippet and f.rule_snippet not in seen:
                    seen.add(f.rule_snippet)
                    snippets.append(f.rule_snippet)
            snippet = "\n".join(snippets[:5])
            if len(snippets) > 5:
                snippet += f"\n... and {len(snippets) - 5} more rule(s)"
            base = group[0]
            result.append(
                Finding(
                    severity=base.severity,
                    rule_snippet=snippet,
                    issue_title=f"{base.issue_title} ({len(group)} rules)",
                    description=base.description,
                    remediation_cli=base.remediation_cli,
                )
            )
        return result

    @staticmethod
    def _merge_findings(
        static_findings: list[Finding], llm: LLMAuditResult | None
    ) -> list[Finding]:
        """Объединить findings: статические всегда первичны, LLM — добавляет."""
        merged: list[Finding] = list(static_findings)
        if llm is None:
            return merged
        seen_titles = {_normalize_title(f.issue_title) for f in static_findings}
        for llm_finding in llm.findings:
            key = _normalize_title(llm_finding.issue_title)
            if key in seen_titles:
                continue  # статический finding авторитетен при совпадении
            seen_titles.add(key)
            merged.append(
                Finding(
                    severity=llm_finding.severity,
                    rule_snippet=llm_finding.rule_snippet,
                    issue_title=llm_finding.issue_title,
                    description=llm_finding.description,
                    remediation_cli=llm_finding.remediation_cli,
                )
            )
        return merged

    @staticmethod
    def _resolve_risk(
        static_risk: RiskLevel,
        ml_risk: RiskLevel,
        llm: LLMAuditResult | None,
    ) -> RiskLevel:
        """Защита от Prompt Injection: итог не ниже уровня детерминированных
        слоёв (статика + ML). LLM может только повысить риск."""
        deterministic = highest_risk(static_risk, ml_risk)
        if llm is None:
            return deterministic
        return highest_risk(deterministic, llm.overall_risk)

    @staticmethod
    def _build_summary(
        findings: list[Finding],
        llm: LLMAuditResult | None,
        mode: Literal["hybrid_llm", "static_fallback"],
    ) -> str:
        """Собрать краткое резюме для инженера ИБ."""
        if mode == "hybrid_llm" and llm is not None and llm.summary.strip():
            base = llm.summary.strip()
            note = (
                " The deterministic layer additionally recorded "
                f"{len(findings)} finding(s)."
                if findings
                else ""
            )
            return (base + note)[:_SUMMARY_MAX_LEN]

        counts: Counter[str] = Counter(f.severity for f in findings)
        if not findings:
            return (
                "Deterministic checks found no issues: chains end with explicit "
                "drop rules, management access is restricted and stateful rules "
                "are in place. Re-run the audit periodically after "
                "configuration changes."
            )
        parts: list[str] = [
            f"Static analysis found {len(findings)} finding(s): "
            + ", ".join(
                f"{counts[sev]} {sev}"
                for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
                if counts.get(sev)
            )
            + "."
        ]
        top = [
            f.issue_title
            for f in findings
            if f.severity in ("CRITICAL", "HIGH")
        ][:3]
        if top:
            parts.append("Top issues: " + "; ".join(top) + ".")
        parts.append(
            "Ollama is unavailable or disabled - only the deterministic layer "
            "ran (analysis_mode=static_fallback)."
        )
        return " ".join(parts)

