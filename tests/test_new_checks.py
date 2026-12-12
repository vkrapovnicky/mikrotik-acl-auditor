"""Tests for the expanded rule set and the Isolation-Forest ML layer.

Covers each newly added deterministic check (no explicit src, unreachable
shadowing, duplicates, mergeable, excessive permissions, spoofing, migration,
performance), the three ML anomaly checks, and the ``POST /audit`` endpoint
with optional traffic counters.
"""

from __future__ import annotations

from pathlib import Path

from app.ml_checks import run_ml_audit
from app.rules import parse_filter_rules, run_static_audit

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"
SECURE = (EXAMPLES / "secure_mikrotik.rsc").read_text(encoding="utf-8")


def _titles(config: str) -> list[str]:
    return [f.issue_title for f in run_static_audit(config).findings]


# --- static checks ----------------------------------------------------------------


def test_missing_explicit_src_is_flagged() -> None:
    config = (
        "/ip firewall filter\n"
        "add action=accept chain=input protocol=tcp dst-port=8080\n"
        "add action=drop chain=input\n"
    )
    assert any("missing explicit source" in t for t in _titles(config))


def test_stateful_accept_without_src_is_not_flagged() -> None:
    # established/related only -> safe, no src needed
    config = (
        "/ip firewall filter\n"
        "add action=accept chain=forward connection-state=established,related\n"
        "add action=drop chain=forward\n"
    )
    assert not any("missing explicit source" in t for t in _titles(config))


def test_drop_above_accept_is_flagged_unreachable() -> None:
    config = (
        "/ip firewall filter\n"
        "add action=drop chain=forward protocol=tcp\n"
        "add action=accept chain=forward protocol=tcp dst-port=80\n"
        "add action=drop chain=forward\n"
    )
    assert any("Shadowed accept rule" in t for t in _titles(config))


def test_exact_duplicate_is_flagged() -> None:
    config = (
        "/ip firewall filter\n"
        "add action=accept chain=forward protocol=tcp dst-port=80\n"
        "add action=accept chain=forward protocol=tcp dst-port=80\n"
        "add action=drop chain=forward\n"
    )
    assert any("Duplicate rule" in t for t in _titles(config))


def test_adjacent_mergeable_pair_is_flagged() -> None:
    config = (
        "/ip firewall filter\n"
        "add action=accept chain=forward protocol=tcp dst-port=80\n"
        "add action=accept chain=forward protocol=tcp dst-port=443\n"
        "add action=drop chain=forward\n"
    )
    assert any("Mergeable rules" in t for t in _titles(config))


def test_broad_address_is_flagged() -> None:
    config = (
        "/ip firewall filter\n"
        "add action=accept chain=forward src-address=0.0.0.0/0\n"
        "add action=drop chain=forward\n"
    )
    assert any("Overly broad rule" in t for t in _titles(config))


def test_broad_port_range_is_flagged() -> None:
    config = (
        "/ip firewall filter\n"
        "add action=accept chain=forward protocol=tcp dst-port=1-65535\n"
        "add action=drop chain=forward\n"
    )
    assert any("Overly broad rule" in t for t in _titles(config))


def test_private_source_on_wan_is_flagged() -> None:
    config = (
        "/interface list\n"
        "add name=WAN members=ether5\n"
        "/ip firewall filter\n"
        "add action=accept chain=forward in-interface-list=WAN src-address=192.168.1.0/24\n"
        "add action=drop chain=forward\n"
    )
    assert any("Private source accepted" in t for t in _titles(config))


def test_log_without_prefix_is_flagged() -> None:
    config = (
        "/ip firewall filter\n"
        "add action=drop chain=input protocol=icmp log=yes\n"
        "add action=drop chain=input\n"
    )
    assert any("log-prefix" in t for t in _titles(config))


def test_tarpit_action_is_flagged() -> None:
    config = (
        "/ip firewall filter\n"
        "add action=tarpit chain=input protocol=tcp dst-port=135\n"
        "add action=drop chain=input\n"
    )
    assert any("tarpit" in t for t in _titles(config))


def test_chain_too_long_is_flagged() -> None:
    lines = ["/ip firewall filter"]
    for i in range(26):
        action = "drop" if i % 2 == 0 else "accept"
        lines.append(
            f"add action={action} chain=forward dst-port={80 + i} "
            "protocol=tcp connection-state=established,related"
        )
    config = "\n".join(lines)
    assert any("too many rules" in t for t in _titles(config))


def test_total_too_large_is_flagged() -> None:
    lines = ["/ip firewall filter"]
    for i in range(81):
        lines.append(
            f"add action=drop chain=forward dst-port={1000 + i} protocol=udp "
            f"src-address-list=L{i}"
        )
    config = "\n".join(lines)
    assert any("too large" in t for t in _titles(config))


def test_secure_config_stays_low() -> None:
    result = run_static_audit(SECURE)
    assert result.risk == "LOW"
    serious = [f for f in result.findings if f.severity in ("CRITICAL", "HIGH", "MEDIUM")]


# --- ML layer ---------------------------------------------------------------------


ML_OUTLIER = (
    "/ip firewall filter\n"
    "add action=accept chain=input connection-state=new src-address-list=A dst-port=80 protocol=tcp\n"
    "add action=accept chain=input connection-state=new src-address-list=B dst-port=81 protocol=tcp\n"
    "add action=accept chain=input connection-state=new src-address-list=C dst-port=82 protocol=tcp\n"
    "add action=accept chain=input connection-state=new src-address-list=D dst-port=83 protocol=tcp\n"
    "add action=accept chain=input connection-state=new src-address-list=E dst-port=84 protocol=tcp\n"
    "add action=accept chain=input connection-state=new src-address-list=F dst-port=85 protocol=tcp\n"
    "add action=drop chain=output protocol=icmp\n"
)


def test_ml_flags_structural_outlier() -> None:
    rules = parse_filter_rules(ML_OUTLIER)
    result = run_ml_audit(rules)
    assert result.risk == "LOW"  # anomaly findings are advisory (LOW)
    assert result.findings, "expected at least one anomaly finding"
    snippets = [f.rule_snippet for f in result.findings]
    # the odd drop/icmp/output rule (last rule) should be flagged
    assert any("drop" in s and "icmp" in s for s in snippets)


def test_ml_no_findings_for_tiny_rule_set() -> None:
    config = (
        "/ip firewall filter\n"
        "add action=accept chain=input\n"
        "add action=drop chain=input\n"
    )
    rules = parse_filter_rules(config)
    assert len(rules) < 4
    assert run_ml_audit(rules).findings == []


def test_ml_counter_anomaly() -> None:
    rules = parse_filter_rules(ML_OUTLIER)
    counters = {str(i): 100 for i in range(len(rules))}
    counters[str(len(rules) - 1)] = 1_000_000  # make the last rule an outlier
    result = run_ml_audit(rules, counters=counters)
    titles = [f.issue_title for f in result.findings]
    assert any("counter anomaly" in t for t in titles)
    flagged = [f for f in result.findings if "counter anomaly" in f.issue_title]
    assert any("icmp" in f.rule_snippet for f in flagged)


def test_ml_no_counters_no_counter_findings() -> None:
    rules = parse_filter_rules(ML_OUTLIER)
    result = run_ml_audit(rules, counters=None)
    assert not any("counter anomaly" in f.issue_title for f in result.findings)


# --- /audit endpoint integration --------------------------------------------------


def test_audit_endpoint_with_counters(no_db_client) -> None:
    counters = {str(i): 100 for i in range(7)}
    counters["6"] = 1_000_000
    r = no_db_client.post(
        "/audit", json={"config_text": ML_OUTLIER, "use_llm": False, "counters": counters}
    )
    assert r.status_code == 200
    body = r.json()
    assert body["analysis_mode"] == "static_fallback"
    titles = [f["issue_title"] for f in body["findings"]]
    assert any("counter anomaly" in t for t in titles)
    # anomaly findings must be advisory (LOW) and not raise the risk floor
    for f in body["findings"]:
        if "anomaly" in f["issue_title"].lower():
            assert f["severity"] == "LOW"


def test_audit_endpoint_counters_must_be_numeric(no_db_client) -> None:
    r = no_db_client.post(
        "/audit",
        json={"config_text": ML_OUTLIER, "use_llm": False, "counters": {"0": "ten"}},
    )
    assert r.status_code == 422  # 'ten' is not a float


def test_audit_endpoint_ignores_unknown_counter_keys(no_db_client) -> None:
    r = no_db_client.post(
        "/audit",
        json={
            "config_text": ML_OUTLIER,
            "use_llm": False,
            "counters": {"0": 1.0, "999": 10.0},  # 999 out of range
        },
    )
    assert r.status_code == 200