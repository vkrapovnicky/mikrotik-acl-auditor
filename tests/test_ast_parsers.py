"""Единичные тесты AST-модели и парсеров (БД не требуется).

Структура дерева (единая онтология, см. app/ast.py):

    rule
    ├── chain        (value="input")
    ├── match        — конъюнкция условий
    │   ├── protocol (value="tcp")
    │   ├── source
    │   │   └── address        (value="10.0.0.1")
    │   ├── destination
    │   │   └── port-range     (value="22")
    │   └── state              (value="established,related")
    ├── action       (value="accept")
    ├── modifiers              (modifier: log, log-prefix, ...)
    └── comment                (value="...")

Дети ``rule`` — в каноническом порядке chain → match → action →
modifiers → comment; имена узлов канонические (src-address, dst-port,
protocol, ...) и единые для всех диалектов.
"""

from __future__ import annotations

from app.ast import ASTNode, NodeType
from app.parsers import ParseError, detect_dialect, parse_configuration

MIKROTIK_SAMPLE = """# rule 0 - accept established connections
/ip firewall filter
add chain=forward action=accept connection-state=established,related src-address=192.168.0.0/16
add chain=input action=accept src-address=10.0.0.1 protocol=tcp dst-port=22 comment=ssh
add chain=input action=drop protocol=icmp log=yes log-prefix="ICMP-BLOCK" disabled=no
add chain=forward action=reject connection-nat-state=!dst-nat tcp-flags=syn protocol=tcp
"""

IPTABLES_SAMPLE = """*filter
:INPUT DROP [0:0]
:FORWARD ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
:DROP_LOG - [0:0]
-A INPUT -s 192.168.0.0/16 -m state --state ESTABLISHED,RELATED -j ACCEPT
-A INPUT -p tcp --dport 22 -m multiport --dports 80,443 -j ACCEPT
-A INPUT ! -d 127.0.0.0/8 -p tcp --dport 3306 -m limit --limit 1/min -j DROP_LOG
-A FORWARD -m comment --comment "tagged" -j DROP_LOG
COMMIT
"""

FIREWALLD_SAMPLE = """<firewall>
  <zone name="public">
    <short>Public</short>
    <service name="ssh"/>
    <port port="443" protocol="tcp"/>
    <ip protocol="icmpv6"/>
    <module name="nf_conntrack"/>
    <log prefix="FW-DROP" level="info"/>
    <masquerade/>
    <drop/>
    <interface name="eth0">
      <bt address="192.168.1.50"/>
    </interface>
    <rich>
      <rule family="ipv4">
        <source address="10.0.0.0/8"/>
        <destination address="172.16.0.0/12"/>
        <service name="https"/>
        <port port="8080" protocol="tcp"/>
        <icmpv6-type name="echo-request"/>
        <mac address="00:11:22:33:44:55"/>
        <set name="trusted"/>
        <action>
          <drop/>
        </action>
      </rule>
    </rich>
  </zone>
</firewall>
"""

PACKET_FILTER_SAMPLE = """# OPNsense / FreeBSD pf (packet filter) — /etc/pf.conf
set skip on lo0
set optimization normal
ext_if="em0"
int_if="em1"
lan_net="192.168.1.0/24"

# allow established/related back in
pass in quick on $int_if inet proto tcp from any to any flags S/SA keep state
# ssh from the LAN only
pass in on $int_if inet proto tcp from $lan_net to any port 22 keep state
# ssh open from any on the WAN (mgmt exposed)
pass in on $ext_if inet proto tcp from any to any port 22 keep state
# dns open from any in inbound (amplification risk)
pass in inet proto udp from any to any port 53
# block spoofed private sources on the WAN
block in on $ext_if inet proto tcp from ! 10.0.0.0/8 to any log
"""


# --- AST-модели --------------------------------------------------------------


def test_ast_node_dict_roundtrip() -> None:
    rule = parse_configuration(MIKROTIK_SAMPLE).rules[1]
    clone = ASTNode.from_dict(rule.root.to_dict())
    assert clone.to_dict() == rule.root.to_dict()
    assert rule.node_count() == len(list(rule.root.iter_nodes()))


def test_mikrotik_rule_structure() -> None:
    rule = parse_configuration(MIKROTIK_SAMPLE).rules[1]
    assert rule.chain == "input"
    assert rule.action == "accept"
    assert rule.dialect == "mikrotik"
    assert "add chain=input" in rule.raw
    # comment из команды — отдельный узел COMMENT
    assert rule.root.find(NodeType.COMMENT)[0].value == "ssh"

    match = rule.root.find(NodeType.MATCH)[0]
    assert match.find(NodeType.PROTOCOL)[0].value == "tcp"
    source = rule.root.find(NodeType.SOURCE)[0]
    assert source.find(NodeType.ADDRESS)[0].value == "10.0.0.1"
    port = rule.root.find(NodeType.DESTINATION)[0].find(NodeType.PORT_RANGE)[0]
    assert port.name == "dst-port"
    assert port.value == "22"


def test_mikrotik_state_and_negation() -> None:
    rule = parse_configuration(MIKROTIK_SAMPLE).rules[0]
    state = rule.root.find(NodeType.STATE)[0]
    assert state.value == "established,related"
    assert state.negated is False

    # !dst-nat — отрицание сохраняется флагом negated
    nat_state = next(
        n for n in parse_configuration(MIKROTIK_SAMPLE).rules[3].root.find(NodeType.OTHER)
        if n.name == "connection-nat-state"
    )
    assert nat_state.value == "dst-nat"
    assert nat_state.negated is True


def test_mikrotik_modifiers_and_comment() -> None:
    rule = parse_configuration(MIKROTIK_SAMPLE).rules[2]
    modifiers = rule.root.find(NodeType.MODIFIER)
    by_name = {m.name: m.value for m in modifiers}
    assert by_name["log"] == "yes"
    assert by_name["log-prefix"] == "ICMP-BLOCK"
    assert by_name["disabled"] == "no"
    # modifiers собраны под одним узлом MODIFIERS
    assert rule.root.find(NodeType.MODIFIERS)[0].children == modifiers


def test_mikrotik_meta() -> None:
    result = parse_configuration(MIKROTIK_SAMPLE)
    assert result.meta["section"] == "/ip firewall filter"
    assert len(result.rules) == 4
    assert [r.position for r in result.rules] == [0, 1, 2, 3]



def test_detect_dialects() -> None:
    assert detect_dialect(MIKROTIK_SAMPLE) == "mikrotik"
    assert detect_dialect(IPTABLES_SAMPLE) == "iptables"
    assert detect_dialect(FIREWALLD_SAMPLE) == "firewalld"
    assert detect_dialect(PACKET_FILTER_SAMPLE) == "packet-filter"
    # без маркеров — диалект по умолчанию
    assert detect_dialect("") == "mikrotik"


def test_explicit_dialect_mismatch_parsing_gives_no_rules() -> None:
    result = parse_configuration(MIKROTIK_SAMPLE, dialect="iptables")
    assert result.dialect == "iptables"
    assert result.rules == []


def test_unknown_dialect_raises() -> None:
    try:
        parse_configuration("x", dialect="nftables")
        assert False, "ParseError expected"
    except ParseError as exc:
        assert "nftables" in str(exc)


def test_malformed_firewalld_xml_raises() -> None:
    try:
        parse_configuration("<firewall><zone")
        assert False, "ParseError expected"
    except ParseError:
        pass


# --- firewalld ---------------------------------------------------------------


def test_firewalld_zone_level_rules() -> None:
    """Zone-level элементы — implicit-accept правила, порядок документа."""
    result = parse_configuration(FIREWALLD_SAMPLE)
    assert [r.position for r in result.rules] == [0, 1, 2, 3]
    assert all(r.chain == "zone:public" for r in result.rules)

    service_rule = result.rules[0]
    assert service_rule.action == "accept"
    assert service_rule.root.find(NodeType.SERVICE)[0].value == "ssh"

    port_rule = result.rules[1]
    assert port_rule.root.find(NodeType.PORT_RANGE)[0].value == "443"
    assert port_rule.root.find(NodeType.PROTOCOL)[0].value == "tcp"

    masq_rule = result.rules[2]
    assert any(n.name == "masquerade" for n in masq_rule.root.find(NodeType.OTHER))


def test_firewalld_zone_meta() -> None:
    meta = parse_configuration(FIREWALLD_SAMPLE).meta
    assert meta["zone"] == "public"
    assert meta["default_action"] == "drop"  # <drop/> — дефолтное действие зоны
    assert "log prefix=FW-DROP level=info" in meta["zone_elements"]
    assert "module name=nf_conntrack" in meta["zone_elements"]


def test_firewalld_rich_rule() -> None:
    rule = parse_configuration(FIREWALLD_SAMPLE).rules[3]
    assert rule.chain == "zone:public"
    # <action><drop/></action> — действие rich-rule
    assert rule.action == "drop"
    # family="ipv4" — в modifiers
    modifiers = {m.name: m.value for m in rule.root.find(NodeType.MODIFIER)}
    assert modifiers["family"] == "ipv4"

    assert rule.root.find(NodeType.SERVICE)[0].value == "https"
    assert rule.root.find(NodeType.SOURCE)[0].find(NodeType.ADDRESS)[0].value == "10.0.0.0/8"
    dest = rule.root.find(NodeType.DESTINATION)[0]
    assert dest.find(NodeType.ADDRESS)[0].value == "172.16.0.0/12"
    assert dest.find(NodeType.PORT_RANGE)[0].value == "8080"
    assert rule.root.find(NodeType.ICMP)[0].value == "echo-request"
    mac = next(n for n in rule.root.find(NodeType.OTHER) if n.name == "mac")
    assert mac.value == "00:11:22:33:44:55"
    set_node = next(n for n in rule.root.find(NodeType.OTHER) if n.name == "set")
    assert set_node.value == "trusted"


def test_firewalld_bare_rule_and_policy() -> None:
    # одиночный <rule> без зоны — chain="default"
    bare = parse_configuration(
        '<rule><source address="1.2.3.4"/><action><reject type="icmp-host-unreachable"/></action></rule>'
    )
    assert bare.rules[0].chain == "default"
    assert bare.rules[0].action == "reject"
    reject = next(n for n in bare.rules[0].root.find(NodeType.OTHER) if n.name == "reject")
    assert reject.value == "icmp-host-unreachable"

    # <policy action=...> — альтернативный способ задать действие
    policy = parse_configuration(
        '<rich><rule><service name="ssh"/><policy action="accept"/></rule></rich>'
    )
    assert policy.rules[0].action == "accept"
    assert policy.rules[0].root.find(NodeType.SERVICE)[0].value == "ssh"


# --- нормализованные записи для ast_nodes ------------------------------------


def test_flatten_paths_and_order() -> None:
    rule = parse_configuration(MIKROTIK_SAMPLE).rules[1]
    rows = rule.flatten()
    assert rows[0].path == "0"
    assert rows[0].parent_path is None
    assert rows[0].depth == 0
    assert rows[0].node.type == NodeType.RULE
    # родитель всегда предшествует детям; путь ребёнка продолжает путь родителя
    seen: set[str] = set()
    for row in rows:
        if row.parent_path is not None:
            assert row.parent_path in seen
            assert row.path == f"{row.parent_path}.{row.seq}"
        seen.add(row.path)
    types = {row.node.type for row in rows}
    assert {NodeType.RULE, NodeType.CHAIN, NodeType.ACTION, NodeType.MATCH, NodeType.COMMENT} <= types


def test_ast_node_row_data_negated() -> None:
    rule = parse_configuration(MIKROTIK_SAMPLE).rules[3]
    row = next(r for r in rule.flatten() if r.node.name == "connection-nat-state")
    assert row.node.value == "dst-nat"
    assert row.node.negated is True


# --- интеграция со старым парсером аудита -------------------------------------


def test_legacy_rule_model_still_works() -> None:
    from app.rules import FilterRule, parse_filter_rules

    text = "/ip firewall filter\nadd chain=forward action=accept src-address=10.0.0.0/24\n"
    rules = parse_filter_rules(text)
    assert len(rules) == 1
    assert isinstance(rules[0], FilterRule)
    assert rules[0].chain == "forward"
    assert rules[0].action == "accept"
    assert rules[0].param("src-address") == "10.0.0.0/24"



# --- iptables ----------------------------------------------------------------


def test_iptables_policies_in_meta() -> None:
    result = parse_configuration(IPTABLES_SAMPLE)
    assert result.meta["table"] == "filter"
    assert result.meta["chain_policies"] == {
        "INPUT": "DROP",
        "FORWARD": "ACCEPT",
        "OUTPUT": "ACCEPT",
    }


def test_iptables_rule_structure() -> None:
    rule = parse_configuration(IPTABLES_SAMPLE).rules[0]
    # встроенные цепочки и цели нормализуются к нижнему регистру (как в RouterOS)
    assert rule.chain == "input"
    assert rule.action == "accept"
    assert rule.root.find(NodeType.SOURCE)[0].find(NodeType.ADDRESS)[0].value == "192.168.0.0/16"
    state = rule.root.find(NodeType.STATE)[0]
    assert state.value == "established,related"


def test_iptables_match_options_and_negation() -> None:
    # multiport разбит на отдельные port-range узлы
    rule = parse_configuration(IPTABLES_SAMPLE).rules[1]
    ports = rule.root.find(NodeType.DESTINATION)[0].find(NodeType.PORT_RANGE)
    assert [p.value for p in ports] == ["22", "80", "443"]

    # "!" перед -d — отрицание адреса
    negated = parse_configuration(IPTABLES_SAMPLE).rules[2]
    addresses = negated.root.find(NodeType.ADDRESS)
    assert addresses[0].negated is True
    assert addresses[0].value == "127.0.0.0/8"
    # имя other-узла нормализовано (без дефисов)
    limit = next(n for n in negated.root.find(NodeType.OTHER) if n.name == "limit")
    assert limit.value == "1/min"


def test_iptables_comment_and_user_chain() -> None:
    rule = parse_configuration(IPTABLES_SAMPLE).rules[3]
    # -m comment --comment — узел COMMENT на уровне правила
    assert rule.root.find(NodeType.COMMENT)[0].value == "tagged"
    # jump в пользовательскую цепь — действие не нормализуется
    assert rule.action == "DROP_LOG"
    assert rule.root.find(NodeType.ACTION)[0].value == "DROP_LOG"


# --- packet-filter -----------------------------------------------------------


def test_packet_filter_rule_structure() -> None:
    rule = parse_configuration(PACKET_FILTER_SAMPLE).rules[1]
    assert rule.chain == "in"
    assert rule.action == "accept"
    assert rule.dialect == "packet-filter"
    # raw сохраняет исходную строку с переменными ($int_if, $lan_net)
    assert "pass in on $int_if" in rule.raw
    match = rule.root.find(NodeType.MATCH)[0]
    # proto tcp
    assert match.find(NodeType.PROTOCOL)[0].value == "tcp"
    # from $lan_net -> source/address (значение подставлено)
    source = rule.root.find(NodeType.SOURCE)[0]
    assert source.find(NodeType.ADDRESS)[0].value == "192.168.1.0/24"
    # on $int_if -> source/interface
    assert source.find(NodeType.INTERFACE)[0].value == "em1"
    # to any port 22 -> destination/{address, port-range}
    dest = rule.root.find(NodeType.DESTINATION)[0]
    assert dest.find(NodeType.ADDRESS)[0].value == "any"
    port = dest.find(NodeType.PORT_RANGE)[0]
    assert port.name == "dst-port"
    assert port.value == "22"


def test_packet_filter_state_and_negation() -> None:
    # keep state -> modifier keep-state
    keep = next(
        m for m in parse_configuration(PACKET_FILTER_SAMPLE).rules[0].root.find(NodeType.MODIFIER)
        if m.name == "keep-state"
    )
    assert keep.value is None
    # flags S/SA -> OTHER
    flags = next(
        n for n in parse_configuration(PACKET_FILTER_SAMPLE).rules[0].root.find(NodeType.OTHER)
        if n.name == "flags"
    )
    assert flags.value == "S/SA"
    # from ! 10.0.0.0/8 — отрицание сохраняется флагом negated,
    # имя узла — каноническое (src-address)
    negated = next(
        a for a in parse_configuration(PACKET_FILTER_SAMPLE).rules[4].root.find(NodeType.ADDRESS)
        if a.name == "src-address"
    )
    assert negated.value == "10.0.0.0/8"
    assert negated.negated is True


def test_packet_filter_modifiers() -> None:
    rule = parse_configuration(PACKET_FILTER_SAMPLE).rules[0]
    by_name = {m.name: m.value for m in rule.root.find(NodeType.MODIFIER)}
    assert "quick" in by_name
    assert "keep-state" in by_name
    # modifiers собраны под одним узлом MODIFIERS
    assert rule.root.find(NodeType.MODIFIERS)[0].children == rule.root.find(NodeType.MODIFIER)

    # log -> modifier
    log_rule = parse_configuration(PACKET_FILTER_SAMPLE).rules[4]
    assert {m.name for m in log_rule.root.find(NodeType.MODIFIER)} == {"log"}


def test_packet_filter_meta_and_positions() -> None:
    result = parse_configuration(PACKET_FILTER_SAMPLE)
    assert result.dialect == "packet-filter"
    # переменные и set-директивы — в meta, а не в правилах
    assert result.meta["variables"] == {
        "ext_if": "em0",
        "int_if": "em1",
        "lan_net": "192.168.1.0/24",
    }
    assert "set skip on lo0" in result.meta["set"]
    assert len(result.rules) == 5
    assert all(r.dialect == "packet-filter" for r in result.rules)
    assert [r.position for r in result.rules] == [0, 1, 2, 3, 4]


def test_packet_filter_explicit_dialect_and_mismatch() -> None:
    # явный диалект: одиночная команда pf парсится
    bare = parse_configuration(
        "pass in inet proto tcp from any to any port 22", dialect="packet-filter"
    )
    assert bare.rules[0].chain == "in"
    assert bare.rules[0].action == "accept"
    # iptables-текст под диалектом packet-filter — правил нет (нет pass/block)
    mismatch = parse_configuration(IPTABLES_SAMPLE, dialect="packet-filter")
    assert mismatch.dialect == "packet-filter"
    assert mismatch.rules == []


# --- структурная эквивалентность между диалектами ----------------------------


def _tree_shape(node: ASTNode) -> tuple:
    """Каноническая форма поддерева: (type, name, negated) + дети.

    Значения не сравниваются — это литералы конкретного диалекта.
    Дети сортируются по (type, name): порядок условий внутри ``match``
    семантически неважен (конъюнкция).
    """
    return (
        (node.type.value, node.name, node.negated),
        tuple(
            sorted(
                (_tree_shape(child) for child in node.children),
                key=lambda s: (s[0][0], s[0][1] or ""),
            )
        ),
    )


def test_mikrotik_iptables_identical_structure() -> None:
    """Одно и то же логическое правило в RouterOS и iptables — одинаковые структуры."""
    mt = parse_configuration(
        "/ip firewall filter\n"
        "add chain=input action=accept protocol=tcp src-address=192.168.0.0/16 "
        "dst-port=22 connection-state=established,related\n"
    ).rules[0]
    ipt = parse_configuration(
        "*filter\n"
        "-A INPUT -s 192.168.0.0/16 -p tcp --dport 22 "
        "-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n"
        "COMMIT\n"
    ).rules[0]
    assert _tree_shape(mt.root) == _tree_shape(ipt.root)
    # state нормализован одинаково в обоих диалектах
    assert (
        mt.root.find(NodeType.STATE)[0].value
        == ipt.root.find(NodeType.STATE)[0].value
        == "established,related"
    )
    # встроенная цепочка iptables нормализована как в RouterOS
    assert ipt.chain == mt.chain == "input"


def test_cross_dialect_common_core() -> None:
    """Одно и то же правило во всех четырёх диалектах: единый канонический стержень."""
    texts = {
        "mikrotik": (
            "/ip firewall filter\n"
            "add chain=input action=accept protocol=tcp "
            "src-address=192.168.0.0/16 dst-port=22\n"
        ),
        "iptables": (
            "*filter\n"
            "-A INPUT -s 192.168.0.0/16 -p tcp --dport 22 -j ACCEPT\n"
            "COMMIT\n"
        ),
        "packet-filter": "pass in inet proto tcp from 192.168.0.0/16 to any port 22\n",
        "firewalld": (
            '<rule><source address="192.168.0.0/16"/>'
            '<port port="22" protocol="tcp"/>'
            "<action><accept/></action></rule>"
        ),
    }
    for dialect, text in texts.items():
        rule = parse_configuration(text, dialect=dialect).rules[0]
        assert rule.action == "accept", dialect
        chain = rule.root.find(NodeType.CHAIN)[0]
        assert chain.name == "chain", dialect
        protocol = rule.root.find(NodeType.PROTOCOL)[0]
        assert (protocol.name, protocol.value) == ("protocol", "tcp"), dialect
        src_addr = rule.root.find(NodeType.SOURCE)[0].find(NodeType.ADDRESS)[0]
        assert (src_addr.name, src_addr.value) == ("src-address", "192.168.0.0/16"), dialect
        dst_port = rule.root.find(NodeType.DESTINATION)[0].find(NodeType.PORT_RANGE)[0]
        assert (dst_port.name, dst_port.value) == ("dst-port", "22"), dialect
        assert rule.root.find(NodeType.ACTION)[0].name == "action", dialect

