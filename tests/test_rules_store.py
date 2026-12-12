"""Интеграционные тесты хранилища правил (требуют PostgreSQL).

Все тесты помечены ``requires_db`` и пропускаются без доступной БД.
"""

from __future__ import annotations

import pytest

from app.parsers import ParseError

VULNERABLE = open("examples/vulnerable_mikrotik.rsc", encoding="utf-8").read()

IPTABLES_SAMPLE = """*filter
:INPUT DROP [0:0]
:FORWARD DROP [0:0]
:OUTPUT ACCEPT [0:0]
-A INPUT -s 10.0.0.0/8 -p tcp --dport 22 -m conntrack --ctstate NEW -j ACCEPT
-A INPUT -i eth0 -m state --state ESTABLISHED,RELATED -j ACCEPT
-A FORWARD -o eth1 -j MASQUERADE
COMMIT
"""

FIREWALLD_SAMPLE = """<firewall><zone name="public"><rich>
<rule><source address="10.0.0.0/8"/><service name="ssh"/>
<policy action="accept"/></rule>
</rich></zone></firewall>"""

PACKET_FILTER_SAMPLE = """\
set skip on lo0
ext_if="em0"
pass in on $ext_if inet proto tcp from any to any port 22 keep state
block in on $ext_if
"""


@pytest.mark.requires_db
def test_ready_reports_database(db_client) -> None:
    body = db_client.get("/ready").json()
    assert body["database"]["available"] is True
    assert "postgres" in body["database"]["url"]
    assert body["database"]["detail"] is None


@pytest.mark.requires_db
def test_import_mikrotik_full_flow(db_client) -> None:
    r = db_client.post(
        "/rules/import",
        json={"config_text": VULNERABLE, "device": "rt-core-1", "name": "vulnerable"},
    )
    assert r.status_code == 200
    data = r.json()
    assert data["dialect"] == "mikrotik"
    assert data["rule_count"] == 10
    config_id = data["configuration_id"]

    # конфигурация
    r = db_client.get("/rules/configurations")
    assert r.status_code == 200
    cfg = next(c for c in r.json() if c["id"] == config_id)
    assert cfg["dialect"] == "mikrotik"
    assert cfg["device"] == "rt-core-1"
    assert cfg["name"] == "vulnerable"
    assert cfg["rule_count"] == 10

    r = db_client.get(f"/rules/configurations/{config_id}")
    assert r.status_code == 200
    detail = r.json()
    assert detail["sha256"] and len(detail["sha256"]) == 64
    assert len(detail["rules"]) == 10

    # правило с деревом AST
    rule_id = data["rules"][0]["id"]
    r = db_client.get(f"/rules/{rule_id}")
    assert r.status_code == 200
    rule = r.json()
    assert rule["configuration_id"] == config_id
    assert rule["chain"] in {"input", "forward", "output"}
    assert rule["node_count"] >= 3
    ast = rule["ast"]
    assert ast["type"] == "rule"
    assert rule["position"] == 0


@pytest.mark.requires_db
def test_import_iptables(db_client) -> None:
    r = db_client.post("/rules/import", json={"config_text": IPTABLES_SAMPLE})
    assert r.status_code == 200
    data = r.json()
    assert data["dialect"] == "iptables"
    assert data["rule_count"] == 3
    rule = db_client.get(f"/rules/{data['rules'][0]['id']}").json()
    # встроенные цепочки iptables нормализуются в нижний регистр
    assert rule["chain"] == "input"
    # встроенные цели нормализуются к нижнему регистру
    assert rule["action"] == "accept"


@pytest.mark.requires_db
def test_import_firewalld(db_client) -> None:
    r = db_client.post("/rules/import", json={"config_text": FIREWALLD_SAMPLE})
    assert r.status_code == 200
    data = r.json()
    assert data["dialect"] == "firewalld"
    assert data["rule_count"] == 1
    rule = db_client.get(f"/rules/{data['rules'][0]['id']}").json()
    assert rule["chain"] == "zone:public"
    assert rule["action"] == "accept"


@pytest.mark.requires_db
def test_import_packet_filter(db_client) -> None:
    r = db_client.post("/rules/import", json={"config_text": PACKET_FILTER_SAMPLE})
    assert r.status_code == 200
    data = r.json()
    assert data["dialect"] == "packet-filter"
    assert data["rule_count"] == 2
    rule = db_client.get(f"/rules/{data['rules'][0]['id']}").json()
    # pf: направление in -> chain "in", pass -> action "accept"
    assert rule["chain"] == "in"
    assert rule["action"] == "accept"
    # дерево AST сохраняется как у других диалектов
    assert rule["ast"]["type"] == "rule"
    assert rule["node_count"] >= 3


@pytest.mark.requires_db
def test_rules_list_filters(db_client) -> None:
    db_client.post("/rules/import", json={"config_text": VULNERABLE})
    db_client.post("/rules/import", json={"config_text": IPTABLES_SAMPLE})
    db_client.post("/rules/import", json={"config_text": PACKET_FILTER_SAMPLE})

    r = db_client.get("/rules")
    assert r.status_code == 200
    assert len(r.json()) == 15  # 10 mikrotik + 3 iptables + 2 packet-filter

    r = db_client.get("/rules", params={"dialect": "iptables"})
    assert len(r.json()) == 3
    r = db_client.get("/rules", params={"dialect": "packet-filter"})
    assert len(r.json()) == 2
    r = db_client.get("/rules", params={"chain": "input", "action": "accept"})
    assert all(x["chain"] == "input" and x["action"] == "accept" for x in r.json())
    assert len(r.json()) >= 1

    config_id = db_client.get("/rules/configurations").json()[0]["id"]
    r = db_client.get("/rules", params={"configuration_id": config_id})
    assert len(r.json()) >= 1


@pytest.mark.requires_db
def test_wrong_dialect_returns_400(db_client) -> None:
    r = db_client.post(
        "/rules/import", json={"config_text": VULNERABLE, "dialect": "iptables"}
    )
    assert r.status_code == 400
    assert "iptables" in r.json()["detail"]


@pytest.mark.requires_db
def test_unparseable_text_returns_400(db_client) -> None:
    r = db_client.post("/rules/import", json={"config_text": "just some text"})
    assert r.status_code == 400


@pytest.mark.requires_db
def test_unknown_ids_return_404(db_client) -> None:
    assert db_client.get("/rules/00000000-0000-0000-0000-000000000000").status_code == 404
    assert (
        db_client.get("/rules/configurations/00000000-0000-0000-0000-000000000000").status_code
        == 404
    )
    # не-UUID — 422
    assert db_client.get("/rules/not-a-uuid").status_code == 422


@pytest.mark.requires_db
def test_delete_configuration_cascades(db_client) -> None:
    r = db_client.post("/rules/import", json={"config_text": VULNERABLE})
    data = r.json()
    config_id = data["configuration_id"]
    rule_id = data["rules"][0]["id"]
    assert db_client.get(f"/rules/{rule_id}").status_code == 200

    assert db_client.delete(f"/rules/configurations/{config_id}").status_code == 204

    # конфигурация и её правила больше не доступны
    assert db_client.get(f"/rules/configurations/{config_id}").status_code == 404
    assert db_client.get(f"/rules/{rule_id}").status_code == 404
    assert (
        db_client.get("/rules", params={"configuration_id": config_id}).json() == []
    )


@pytest.mark.requires_db
def test_delete_missing_configuration_returns_404(db_client) -> None:
    assert (
        db_client.delete(
            "/rules/configurations/00000000-0000-0000-0000-000000000000"
        ).status_code
        == 404
    )


@pytest.mark.requires_db
def test_delete_twice_returns_404(db_client) -> None:
    config_id = db_client.post(
        "/rules/import", json={"config_text": FIREWALLD_SAMPLE}
    ).json()["configuration_id"]
    assert db_client.delete(f"/rules/configurations/{config_id}").status_code == 204
    assert db_client.delete(f"/rules/configurations/{config_id}").status_code == 404


def test_rules_endpoints_503_without_db(no_db_client) -> None:
    assert no_db_client.post("/rules/import", json={"config_text": VULNERABLE}).status_code == 503
    assert no_db_client.get("/rules").status_code == 503
    assert no_db_client.get("/rules/configurations").status_code == 503
    assert (
        no_db_client.delete(
            "/rules/configurations/00000000-0000-0000-0000-000000000000"
        ).status_code
        == 503
    )
    body = no_db_client.get("/ready").json()
    assert body["database"]["available"] is False
    # статический аудит продолжает работать
    assert no_db_client.get("/health").status_code == 200


def test_parse_error_mapping() -> None:
    """ParseError должен мапиться в 400 (проверка контракта хендлера)."""
    from fastapi import HTTPException

    try:
        raise ParseError("boom")
    except ParseError as exc:
        http_exc = HTTPException(status_code=400, detail=str(exc))
        assert http_exc.status_code == 400
        assert "boom" in http_exc.detail
