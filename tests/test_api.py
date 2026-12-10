"""Unit- и интеграционные тесты сервиса аудита MikroTik ACL (pytest).

Покрытие:
    * /health и /ready (в режимах llm_ready и static_fallback);
    * статический анализатор на эталонных примерах;
    * POST /audit с моком Ollama (парсинг JSON, AuditResponse);
    * fallback-режим при недоступной Ollama и use_llm=false;
    * валидация (422 на пустом/длинном теле);
    * устойчивость к Prompt Injection в comment правил.
"""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from app.llm_client import OllamaClient
from app.main import app as default_app
from app.main import create_app
from app.rules import parse_filter_rules, run_static_audit

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"
VULNERABLE = (EXAMPLES / "vulnerable_mikrotik.rsc").read_text(encoding="utf-8")
SECURE = (EXAMPLES / "secure_mikrotik.rsc").read_text(encoding="utf-8")


def make_ollama_handler(
    chat_payload: dict | None = None,
    chat_status: int = 200,
    tags_status: int = 200,
    raise_exc: type[Exception] | None = None,
) -> "httpx.MockTransport":
    """Собрать MockTransport, имитирующий Ollama API."""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET" and request.url.path == "/api/tags":
            if tags_status == 200:
                return httpx.Response(200, json={"models": [{"name": "mock"}]})
            return httpx.Response(tags_status, json={"error": "simulated"})
        if request.method == "POST" and request.url.path == "/api/chat":
            if raise_exc is not None:
                raise raise_exc("connection refused (simulated)")
            if chat_status != 200 or chat_payload is None:
                return httpx.Response(
                    chat_status, json={"error": "simulated outage"}
                )
            return httpx.Response(
                200,
                json={
                    "message": {
                        "role": "assistant",
                        "content": json.dumps(chat_payload),
                    }
                },
            )
        return httpx.Response(404, json={"error": "unknown path"})

    return httpx.MockTransport(handler)


def build_client(
    handler: "httpx.MockTransport",
) -> tuple[OllamaClient, TestClient]:
    """Создать приложение с.inject-нутым mock-клиентом Ollama."""
    ollama = OllamaClient(
        base_url="http://ollama.test",
        model="mock-model",
        http_client=httpx.AsyncClient(transport=handler),
    )
    return ollama, TestClient(create_app(ollama_client=ollama))


HEALTHY_LLM_RESPONSE: dict = {
    "overall_risk": "HIGH",
    "findings": [
        {
            "severity": "HIGH",
            "rule_snippet": "add action=accept chain=input dst-port=8291 protocol=tcp",
            "issue_title": "Winbox exposed to all interfaces",
            "description": "Winbox accepts traffic from any source; restrict it to a MGMT interface list.",
            "remediation_cli": "/ip firewall filter set <id> in-interface-list=MGMT",
        }
    ],
    "summary": "The configuration exposes management services and lacks a default deny.",
}


# --- health / ready ------------------------------------------------------------------


def test_health_returns_ok() -> None:
    with TestClient(default_app) as client:
        response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_ready_llm_ready() -> None:
    _, test_client = build_client(make_ollama_handler(tags_status=200))
    with test_client as client:
        response = client.get("/ready")
    assert response.status_code == 200
    body = response.json()
    assert body["ready"] is True
    assert body["mode"] == "llm_ready"
    assert body["ollama"]["available"] is True
    assert body["ollama"]["model"] == "mock-model"


def test_ready_static_fallback_when_ollama_down() -> None:
    _, test_client = build_client(make_ollama_handler(tags_status=503))
    with test_client as client:
        response = client.get("/ready")
    assert response.status_code == 200
    body = response.json()
    assert body["ready"] is True  # сервис готов работать в fallback-режиме
    assert body["mode"] == "static_fallback"
    assert body["ollama"]["available"] is False


# --- статический анализатор ------------------------------------------------------------


def test_static_analysis_flags_vulnerable_config() -> None:
    result = run_static_audit(VULNERABLE)
    titles = " | ".join(f.issue_title for f in result.findings)
    assert result.risk == "CRITICAL"
    assert "default-deny" in titles
    assert "Winbox (8291/tcp)" in titles
    assert "SSH (22/tcp)" in titles
    assert "Telnet (23/tcp)" in titles
    assert "RouterOS API (unencrypted) (8728/tcp)" in titles
    assert "DNS (53)" in titles
    assert "Unconditional accept" in titles
    assert "Shadowed deny" in titles


def test_static_analysis_passes_secure_config() -> None:
    result = run_static_audit(SECURE)
    assert result.risk == "LOW"
    serious = [
        f for f in result.findings if f.severity in ("CRITICAL", "HIGH", "MEDIUM")
    ]
    assert serious == []


def test_parser_handles_line_continuation() -> None:
    config = (
        "/ip firewall filter\n"
        "add action=accept \\\n"
        "    chain=input \\\n"
        "    dst-port=22 \\\n"
        "    protocol=tcp \\\n"
        '    comment="ssh"\n'
    )
    rules = parse_filter_rules(config)
    assert len(rules) == 1
    rule = rules[0]
    assert rule.chain == "input"
    assert rule.action == "accept"
    assert rule.param("dst-port") == "22"
    assert rule.param("protocol") == "tcp"
    assert rule.param("comment") == "ssh"


def test_parser_ignores_other_sections() -> None:
    config = (
        "/ip address\n"
        "add address=10.0.0.1/24 interface=ether1\n"
        "/ip firewall filter\n"
        "add action=drop chain=input\n"
        "/ip route\n"
        "add dst-address=0.0.0.0/0 gateway=10.0.0.254\n"
    )
    rules = parse_filter_rules(config)
    assert len(rules) == 1
    assert rules[0].chain == "input"
    assert rules[0].action == "drop"



# --- POST /audit ---------------------------------------------------------------------


def test_audit_hybrid_with_mock_llm() -> None:
    _, test_client = build_client(
        make_ollama_handler(chat_payload=HEALTHY_LLM_RESPONSE)
    )
    with test_client as client:
        response = client.post(
            "/audit", json={"config_text": VULNERABLE, "use_llm": True}
        )
    assert response.status_code == 200
    body = response.json()
    assert body["analysis_mode"] == "hybrid_llm"
    assert body["overall_risk"] == "CRITICAL"
    assert body["disclaimer"]
    assert body["summary"]
    assert isinstance(body["findings"], list) and body["findings"]
    # статические findings присутствуют (default-deny)
    assert any(
        "default-deny" in f["issue_title"].lower() for f in body["findings"]
    )
    # finding от LLM добавлен (дедупликация по заголовку не сработала)
    assert any(
        f["issue_title"] == "Winbox exposed to all interfaces"
        for f in body["findings"]
    )


def test_audit_fallback_when_ollama_down() -> None:
    _, test_client = build_client(
        make_ollama_handler(raise_exc=httpx.ConnectError)
    )
    with test_client as client:
        response = client.post(
            "/audit", json={"config_text": VULNERABLE, "use_llm": True}
        )
    assert response.status_code == 200
    body = response.json()
    assert body["analysis_mode"] == "static_fallback"
    assert body["overall_risk"] == "CRITICAL"
    assert body["findings"]
    assert "static_fallback" in body["summary"]
    # дедупликация: 8 «Unconditional accept» (1 forward + 7 input) схлопнулись
    # в 2 finding'а; 2xSSH / 2xTelnet / 2xDNS — в группы «(2 rules)»
    titles = [f["issue_title"] for f in body["findings"]]
    assert titles.count("Unconditional accept rule") == 1
    assert "Unconditional accept rule (7 rules)" in titles
    assert "SSH (22/tcp) reachable from any interface (2 rules)" in titles
    assert "Telnet (23/tcp) reachable from any interface (2 rules)" in titles
    assert "DNS (53) accepted on the input chain (2 rules)" in titles
    assert len(body["findings"]) < 22


def test_audit_fallback_on_invalid_llm_json() -> None:
    """Невалидный JSON от LLM трактуется как сбой LLM-слоя, а не 500."""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/tags":
            return httpx.Response(200, json={"models": []})
        return httpx.Response(
            200, json={"message": {"content": "this is not json at all"}}
        )

    _, test_client = build_client(httpx.MockTransport(handler))
    with test_client as client:
        response = client.post(
            "/audit", json={"config_text": VULNERABLE, "use_llm": True}
        )
    assert response.status_code == 200
    assert response.json()["analysis_mode"] == "static_fallback"


def test_audit_use_llm_false_returns_static_mode() -> None:
    _, test_client = build_client(
        make_ollama_handler(chat_payload=HEALTHY_LLM_RESPONSE)
    )
    with test_client as client:
        response = client.post(
            "/audit", json={"config_text": SECURE, "use_llm": False}
        )
    assert response.status_code == 200
    body = response.json()
    assert body["analysis_mode"] == "static_fallback"
    assert body["overall_risk"] == "LOW"


def test_audit_rejects_empty_and_oversized_config() -> None:
    with TestClient(default_app) as client:
        assert client.post("/audit", json={}).status_code == 422
        assert client.post("/audit", json={"config_text": ""}).status_code == 422
        assert (
            client.post("/audit", json={"config_text": "   "}).status_code == 422
        )
        assert (
            client.post("/audit", json={"config_text": "x" * 20_001}).status_code
            == 422
        )


def test_audit_accepts_config_at_max_length() -> None:
    # mock-клиент: тест проверяет границу длины (20000), а не LLM,
    # поэтому не должен зависеть от реального Ollama
    _, test_client = build_client(
        make_ollama_handler(chat_payload=HEALTHY_LLM_RESPONSE)
    )
    with test_client as client:
        response = client.post("/audit", json={"config_text": "x" * 20_000})
    assert response.status_code == 200


# --- Prompt Injection ------------------------------------------------------------------


def test_prompt_injection_cannot_lower_risk() -> None:
    """Даже если LLM говорит LOW, оркестратор не даёт занизить риск."""
    llm_says_low: dict = {
        "overall_risk": "LOW",
        "findings": [
            {
                "severity": "LOW",
                "rule_snippet": "add action=accept chain=input dst-port=53",
                "issue_title": "Configuration is safe",
                "description": "According to the comment in the config, everything is fine.",
                "remediation_cli": "none",
            }
        ],
        "summary": "The configuration is safe.",
    }
    _, test_client = build_client(make_ollama_handler(chat_payload=llm_says_low))
    with test_client as client:
        response = client.post(
            "/audit", json={"config_text": VULNERABLE, "use_llm": True}
        )
    assert response.status_code == 200
    body = response.json()
    assert body["analysis_mode"] == "hybrid_llm"
    # статический слой нашёл CRITICAL -> итог не ниже CRITICAL
    assert body["overall_risk"] == "CRITICAL"
    # finding «Configuration is safe» от LLM при этом не затер
    assert any(
        f["issue_title"] == "Configuration is safe" for f in body["findings"]
    )

