"""Детерминированный статический анализ правил RouterOS ``/ip firewall filter``.

Модуль — «ground truth» слой гибридного аудита: парсит экспорт RouterOS
(с учётом переносов строк через ``\\``) и находит базовые уязвимости
без участия нейросети. Также задаёт «пол» уровня риска: LLM не вправе
предложить уровень ниже найденного здесь (защита от Prompt Injection).

Реализованные проверки:
    1. Отсутствие default-deny: цепочка не заканчивается безусловным
       ``action=drop``.
    2. Порты управления (SSH 22, Telnet 23, Winbox 8291, API 8728/8729,
       WebFig 80/443) достижимы из любого интерфейса — без
       ``in-interface-list=LAN/MGMT`` или ``src-address-list``.
    3. Открытый DNS ``dst-port=53`` в цепочке ``input`` (риск
       DNS Amplification).
    4. Безусловные ``action=accept`` без ``connection-state``,
       ``src-address-list`` или ``in-interface-list``.
    5. Shadowed rules: широкое accept-правило стоит выше узкого
       deny-правила, и последний не срабатывает.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

from .schemas import Finding, FindingSeverity, RiskLevel, RISK_RANK

#: Порты управления: порт -> (название, severity при открытии наружу)
MGMT_PORTS: dict[int, tuple[str, FindingSeverity]] = {
    22: ("SSH", "HIGH"),
    23: ("Telnet", "HIGH"),
    80: ("WebFig HTTP", "MEDIUM"),
    443: ("WebFig HTTPS", "MEDIUM"),
    8291: ("Winbox", "HIGH"),
    8728: ("RouterOS API (unencrypted)", "HIGH"),
    8729: ("RouterOS API-SSL", "HIGH"),
}

#: значения in-interface-list, считающиеся «внутренними» для управления
TRUSTED_MGMT_INTERFACE_LISTS: frozenset[str] = frozenset({"LAN", "MGMT", "TRUSTED"})

#: значения in-interface-list, считающиеся «внешними»
EXTERNAL_INTERFACE_LISTS: frozenset[str] = frozenset({"WAN", "ALL", "DEFWAN"})

#: параметры, не сужающие матч правила
NON_MATCHER_PARAMS: frozenset[str] = frozenset(
    {"action", "chain", "comment", "disabled", "log", "log-prefix"}
)

_TOKEN_RE = re.compile(r'\S+"[^"]*"|"[^"]*"|\S+')


@dataclass
class FilterRule:
    """Одно распарсенное правило ``/ip firewall filter``."""

    chain: str
    action: str | None
    params: dict[str, str]
    raw: str
    index: int = 0

    def param(self, name: str) -> str | None:
        """Значение параметра правила (например, ``dst_port``) или None."""
        return self.params.get(name)

    def matchers(self) -> set[str]:
        """Названия параметров, сужающих матч правила."""
        return {key for key in self.params if key not in NON_MATCHER_PARAMS}


def _logical_lines(text: str) -> list[str]:
    """Склеить физические строки экспорта, учитывая переносы через ``\\``."""
    logical: list[str] = []
    pending = ""
    for raw in text.splitlines():
        stripped = raw.strip()
        if not stripped:
            if pending:
                logical.append(pending)
                pending = ""
            continue
        if pending:
            if stripped.startswith("\\"):
                stripped = stripped[1:]
            pending = f"{pending} {stripped.strip()}"
            if pending.endswith("\\"):
                pending = pending[:-1].strip()
            else:
                logical.append(pending)
                pending = ""
        else:
            if stripped.endswith("\\"):
                pending = stripped[:-1].strip()
            else:
                logical.append(stripped)
    if pending:
        logical.append(pending)
    return logical


def _tokenize(line: str) -> list[str]:
    """Разбить строку на токены, сохраняя значения в двойных кавычках."""
    return _TOKEN_RE.findall(line)


def _unquote(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value.startswith('"') and value.endswith('"'):
        return value[1:-1]
    return value


def _parse_params(tokens: list[str]) -> dict[str, str]:
    """Разобрать токены ``key=value`` правила в словарь."""
    params: dict[str, str] = {}
    last_key: str | None = None
    for token in tokens:
        if "=" in token:
            key, _, value = token.partition("=")
            key = key.strip()
            if key:
                params[key] = _unquote(value)
                last_key = key
        elif last_key is not None:
            params[last_key] = _unquote(token)
    return params


def _is_filter_section(line: str) -> bool:
    normalized = " ".join(line.strip().split()).lower()
    return normalized == "/ip firewall filter"


def parse_filter_rules(config_text: str) -> list[FilterRule]:
    """Извлечь все правила ``/ip firewall filter`` из текста экспорта."""
    rules: list[FilterRule] = []
    in_filter_section = False
    for line in _logical_lines(config_text):
        if line.startswith("#"):
            continue
        if line.startswith("/"):
            in_filter_section = _is_filter_section(line)
            continue
        tokens = _tokenize(line)
        if not tokens:
            continue
        command = tokens[0].lower()
        if command in ("add", "set"):
            params = _parse_params(tokens[1:])
        elif in_filter_section:
            params = _parse_params(tokens)
        else:
            continue
        if "chain" not in params:
            continue
        if not in_filter_section and not params.get("action"):
            continue
        rules.append(
            FilterRule(
                chain=params["chain"],
                action=params.get("action"),
                params=params,
                raw=line,
            )
        )
    counters: dict[str, int] = {}
    for rule in rules:
        counters[rule.chain] = counters.get(rule.chain, 0) + 1
        rule.index = counters[rule.chain]
    return rules


def _port_spec_to_ranges(spec: str) -> list[tuple[int, int]]:
    """``"80"`` / ``"80-90"`` / ``"22,8728"`` -> список числовых диапазонов."""
    ranges: list[tuple[int, int]] = []
    for part in spec.split(","):
        numbers = [int(n) for n in re.findall(r"\d+", part)]
        if numbers:
            ranges.append((min(numbers), max(numbers)))
    return ranges


def _port_spec_contains(broader: str | None, narrower: str) -> bool:
    """Покрывает ли портовый диапазон ``broader`` диапазон ``narrower``."""
    if broader is None:
        return True
    broad = _port_spec_to_ranges(broader)
    for start, end in _port_spec_to_ranges(narrower):
        if not any(s <= start and end <= e for s, e in broad):
            return False
    return True


def _all_private(spec: str | None) -> bool:
    """Все ли адреса в ``src-address`` — приватные (внутренний LAN)."""
    if not spec:
        return False
    ok = False
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            network = ipaddress.ip_network(part, strict=False)
        except ValueError:
            return False
        if not network.is_private:
            return False
        ok = True
    return ok


def _is_restricted(rule: FilterRule) -> bool:
    """Ограничено ли accept-правило списком интерфейсов/адресов или LAN-источником."""
    if rule.param("src-address-list"):
        return True
    in_list = rule.param("in-interface-list")
    if in_list:
        names = {n.strip().upper() for n in in_list.split(",") if n.strip()}
        if names & TRUSTED_MGMT_INTERFACE_LISTS:
            return True
        if names and not (names & EXTERNAL_INTERFACE_LISTS):
            return True  # непустой «внутренний» список (например, MGMT_VLAN)
    if _all_private(rule.param("src-address")):
        return True
    return False


def _exposed_mgmt_ports(
    rule: FilterRule,
) -> list[tuple[int, str, FindingSeverity]]:
    """Порты управления, которые правило открывает наружу."""
    spec = rule.param("dst-port")
    if not spec:
        return []
    if (rule.param("protocol") or "").lower() == "udp":
        return []
    found: list[tuple[int, str, FindingSeverity]] = []
    seen: set[int] = set()
    for start, end in _port_spec_to_ranges(spec):
        for port in range(max(start, 1), min(end, 65535) + 1):
            if port in MGMT_PORTS and port not in seen:
                seen.add(port)
                name, severity = MGMT_PORTS[port]
                found.append((port, name, severity))
    return found


def _covers(broader: FilterRule, narrower: FilterRule) -> bool:
    """Полностью ли матч ``broader`` покрывает матч ``narrower``."""
    if broader.chain != narrower.chain:
        return False
    dimensions = (
        "protocol", "src-address", "dst-address", "src-port", "dst-port",
        "in-interface", "out-interface", "in-interface-list", "out-interface-list",
        "src-address-list", "dst-address-list", "connection-state",
    )
    for dim in dimensions:
        broad_value = broader.param(dim)
        narrow_value = narrower.param(dim)
        if broad_value is None:
            continue  # wildcard покрывает всё
        if narrow_value is None:
            return False  # narrow матчит больше, чем broad
        if dim in ("src-port", "dst-port"):
            if not _port_spec_contains(broad_value, narrow_value):
                return False
        elif broad_value.strip().upper() != narrow_value.strip().upper():
            return False
    return True



# --- отдельные проверки -------------------------------------------------------------


def _check_default_deny(rules: list[FilterRule]) -> list[Finding]:
    """Проверка 1: конец цепочек input/forward должен быть безусловным drop."""
    findings: list[Finding] = []
    for chain in ("input", "forward"):
        chain_rules = [r for r in rules if r.chain == chain]
        if not chain_rules:
            continue
        last = chain_rules[-1]
        has_unconditional_drop = any(
            r.action == "drop" and not r.matchers() for r in chain_rules
        )
        if last.action == "drop" and not last.matchers():
            continue
        detail = (
            "the last rule of the chain is not an unconditional drop"
            if has_unconditional_drop
            else "the chain contains no unconditional action=drop rule at all"
        )
        findings.append(
            Finding(
                severity="HIGH",
                rule_snippet=last.raw,
                issue_title=f"Missing default-deny in chain '{chain}'",
                description=(
                    f"Default Deny principle is violated in the '{chain}' chain: "
                    f"{detail}. RouterOS has an implicit drop, but an explicit final "
                    "drop rule is a mandatory engineering standard: it documents "
                    "intent, is easier to audit and removes ambiguity when the rule "
                    "set grows (e.g. when an allow rule is added after it)."
                ),
                remediation_cli=(
                    f'/ip firewall filter add action=drop chain={chain} '
                    f'comment="Default deny {chain}"'
                ),
            )
        )
    return findings


def _check_mgmt_ports(rules: list[FilterRule]) -> list[Finding]:
    """Проверка 2: порты управления, достижимые из любого интерфейса."""
    findings: list[Finding] = []
    for rule in rules:
        if rule.chain != "input" or rule.action != "accept":
            continue
        if _is_restricted(rule):
            continue
        for port, name, severity in _exposed_mgmt_ports(rule):
            findings.append(
                Finding(
                    severity=severity,
                    rule_snippet=rule.raw,
                    issue_title=f"{name} ({port}/tcp) reachable from any interface",
                    description=(
                        f"Management port {name} ({port}/tcp) is open on the 'input' "
                        "chain without an in-interface-list (LAN/MGMT) or "
                        "src-address-list restriction. The router's control plane is "
                        "reachable from any network, including the WAN: a classic "
                        "target for brute-force, known CVEs (Winbox) and DDoS."
                    ),
                    remediation_cli=(
                        f'/ip firewall filter add action=accept chain=input protocol=tcp '
                        f'dst-port={port} in-interface-list=MGMT connection-state=new '
                        f'comment="Restrict {name} to MGMT"\n'
                        f"# then disable the redundant rule: "
                        f"/ip firewall filter disable {rule.index}"
                    ),
                )
            )
    return findings


def _check_dns_amplification(rules: list[FilterRule]) -> list[Finding]:
    """Проверка 3: открытый DNS (53) в цепочке input — риск амплификации."""
    findings: list[Finding] = []
    for rule in rules:
        if rule.chain != "input" or rule.action != "accept":
            continue
        if _is_restricted(rule):
            continue
        spec = rule.param("dst-port")
        if not spec or not _port_spec_contains(spec, "53"):
            continue
        findings.append(
            Finding(
                severity="MEDIUM",
                rule_snippet=rule.raw,
                issue_title="DNS (53) accepted on the input chain",
                description=(
                    "Accepting dst-port=53 (tcp/udp) from any source exposes the "
                    "router's DNS service (or its upstream resolver) to "
                    "unsolicited queries: a DNS Amplification DDoS vector and a "
                    "cache-poisoning risk. Inbound DNS from the WAN should be "
                    "allowed only from an explicit src-address-list."
                ),
                remediation_cli=(
                    '/ip firewall filter add action=drop chain=input dst-port=53 '
                    'protocol=tcp,udp comment="Drop unsolicited DNS from WAN"\n'
                    "# or allow only from a list: src-address-list=DNS_CLIENTS"
                ),
            )
        )
    return findings



_UNCONDITIONAL_ACCEPT_SEVERITY: dict[str, FindingSeverity] = {
    "forward": "CRITICAL",
    "input": "HIGH",
    "output": "LOW",
}


def _check_unconditional_accepts(rules: list[FilterRule]) -> list[Finding]:
    """Проверка 4: accept без connection-state / src-address-list / in-interface-list."""
    findings: list[Finding] = []
    for rule in rules:
        if rule.action != "accept":
            continue
        if (
            rule.param("connection-state")
            or rule.param("src-address-list")
            or rule.param("in-interface-list")
        ):
            continue
        severity = _UNCONDITIONAL_ACCEPT_SEVERITY.get(rule.chain, "MEDIUM")
        findings.append(
            Finding(
                severity=severity,
                rule_snippet=rule.raw,
                issue_title="Unconditional accept rule",
                description=(
                    f"Rule #{rule.index} (chain '{rule.chain}') accepts traffic "
                    "without any restriction on connection-state, src-address-list "
                    "or in-interface-list. Such rules break the stateful-first "
                    "principle and are typically the result of quick field fixes."
                ),
                remediation_cli=(
                    f"# narrow rule #{rule.index} (chain '{rule.chain}'), e.g.:\n"
                    "/ip firewall filter set <rule-id> "
                    "connection-state=established,related"
                ),
            )
        )
    return findings


def _check_shadowed_rules(rules: list[FilterRule]) -> list[Finding]:
    """Проверка 5: широкое accept сверху делает узкий deny мёртвым."""
    findings: list[Finding] = []
    chains: dict[str, list[FilterRule]] = {}
    for rule in rules:
        chains.setdefault(rule.chain, []).append(rule)
    for chain, chain_rules in chains.items():
        for deny in chain_rules:
            if deny.action not in ("drop", "reject"):
                continue
            for accept in chain_rules:
                if accept.index >= deny.index:
                    continue
                if accept.action != "accept":
                    continue
                if _covers(accept, deny):
                    findings.append(
                        Finding(
                            severity="MEDIUM",
                            rule_snippet=deny.raw,
                            issue_title="Shadowed deny rule",
                            description=(
                                f"Drop rule #{deny.index} (chain '{chain}') is fully "
                                f"shadowed by the broader accept rule #{accept.index}: "
                                "all traffic this deny rule is supposed to block is "
                                "accepted earlier. The intended restriction never "
                                "takes effect."
                            ),
                            remediation_cli=(
                                "# move the accept below the deny, or narrow the accept:\n"
                                f"/ip firewall filter move <accept-id> "
                                f"position_of_deny_{deny.index}_minus_1"
                            ),
                        )
                    )
                    break  # одной причины на deny-правило достаточно
    return findings

# --- дополнительные статические проверки ------------------------------------------------


#: Chains with more rules than this trigger the performance check.
PERF_RULES_PER_CHAIN = 25
#: Total rules beyond which the whole filter set is considered too large.
PERF_RULES_TOTAL = 80


def _matchers_equal(a: FilterRule, b: FilterRule) -> bool:
    """True if two rules have identical matchers (non-modifier params equal)."""
    for key in set(a.params) | set(b.params):
        if key in NON_MATCHER_PARAMS:
            continue
        if (a.params.get(key) or "") != (b.params.get(key) or ""):
            return False
    return True


def _differing_matchers(a: FilterRule, b: FilterRule) -> list[str]:
    """Matcher param names on which two rules differ."""
    diff = []
    for key in set(a.params) | set(b.params):
        if key in NON_MATCHER_PARAMS:
            continue
        if (a.params.get(key) or "") != (b.params.get(key) or ""):
            diff.append(key)
    return diff


def _is_broad_address(spec: str | None) -> bool:
    """True if the address spec includes 0.0.0.0/0 (the whole space)."""
    if not spec:
        return False
    for part in spec.split(","):
        if part.strip() == "0.0.0.0/0":
            return True
    return False


def _covers_all_ports(spec: str | None) -> bool:
    """True if an explicit port spec covers (nearly) the entire 1-65535 range."""
    if not spec:
        return False
    total = 0
    for part in spec.split(","):
        nums = [int(n) for n in re.findall(r"\d+", part)]
        if nums:
            total += max(nums) - min(nums) + 1
    return total >= 60000




def _check_no_explicit_src(rules: list[FilterRule]) -> list[Finding]:
    """Service accept rules that leave the source address open.

    Complements the 'unconditional accept' check. It targets *service* rules
    (matching a dst-port or tcp/udp) that admit new traffic without limiting
    the source address. Pure stateful accepts (established/related) and ICMP
    rules are safe without an explicit src and are therefore skipped.
    """
    findings = []
    for rule in rules:
        if rule.action != "accept":
            continue
        proto = (rule.param("protocol") or "").lower()
        if proto == "icmp":
            continue  # ICMP rules are fine without a source restriction
        state = (rule.param("connection-state") or "").lower()
        if state and "new" not in state:
            continue  # stateful-only (established/related) is safe
        if rule.param("src-address") or rule.param("src-address-list"):
            continue  # source already restricted
        if not (rule.param("dst-port") or proto in ("tcp", "udp")):
            continue  # not a service rule
        severity = _UNCONDITIONAL_ACCEPT_SEVERITY.get(rule.chain, "MEDIUM")
        findings.append(
            Finding(
                severity=severity,
                rule_snippet=rule.raw,
                issue_title="Accept rule missing explicit source address",
                description=(
                    "The rule opens a service (dst-port or tcp/udp) to new "
                    "traffic but does not limit the source address "
                    "(src-address / src-address-list). Traffic from any source "
                    "IP can reach the service. Add an explicit src-address-list "
                    "for hardening."
                ),
                remediation_cli=(
                    f"/ip firewall filter set {rule.index} "
                    "src-address-list=TRUSTED_SOURCES"
                ),
            )
        )
    return findings


def _check_shadowed_unreachable(rules: list[FilterRule]) -> list[Finding]:
    """Rules made unreachable by an earlier terminating rule (both directions)."""
    findings = []
    chains: dict[str, list[FilterRule]] = {}
    for rule in rules:
        chains.setdefault(rule.chain, []).append(rule)
    for chain, chain_rules in chains.items():
        for j, b in enumerate(chain_rules):
            if b.action not in ("accept", "drop"):
                continue
            for a in chain_rules[:j]:
                if a.action not in ("accept", "drop"):
                    continue
                if a.action == b.action:
                    continue  # identical action -> duplicate, not shadowing
                if not _covers(a, b):
                    continue
                if a.action == "drop" and b.action == "accept":
                    title = "Shadowed accept rule (unreachable)"
                    desc = (
                        f"Accept rule #{b.index} (chain '{chain}') is fully "
                        f"shadowed by the earlier drop rule #{a.index}: all "
                        "traffic this accept rule is meant to allow is dropped "
                        "first. The accept rule never takes effect."
                    )
                else:
                    title = "Shadowed drop rule (unreachable)"
                    desc = (
                        f"Drop rule #{b.index} (chain '{chain}') is fully "
                        f"shadowed by the earlier accept rule #{a.index}: all "
                        "traffic this drop rule is meant to block is accepted "
                        "first. The restriction never takes effect."
                    )
                findings.append(
                    Finding(
                        severity="MEDIUM",
                        rule_snippet=b.raw,
                        issue_title=title,
                        description=desc,
                        remediation_cli=(
                            "# reorder or narrow so the specific rule is reachable:\n"
                            f"/ip firewall filter move {a.index} <after {b.index}>"
                        ),
                    )
                )
                break  # one cause per rule is enough
    return findings



def _check_duplicates(rules: list[FilterRule]) -> list[Finding]:
    """Rules with identical action and identical matchers are redundant."""
    findings = []
    chains: dict[str, list[FilterRule]] = {}
    for rule in rules:
        chains.setdefault(rule.chain, []).append(rule)
    for chain, chain_rules in chains.items():
        for i in range(len(chain_rules)):
            for j in range(i + 1, len(chain_rules)):
                a, b = chain_rules[i], chain_rules[j]
                if a.action is None or a.action != b.action:
                    continue
                if not _matchers_equal(a, b):
                    continue
                findings.append(
                    Finding(
                        severity="LOW",
                        rule_snippet=b.raw,
                        issue_title="Duplicate rule",
                        description=(
                            f"Rule #{b.index} is a duplicate of rule #{a.index}: "
                            f"identical action '{a.action}' and identical "
                            "matchers. Redundant rules bloat the rule set, "
                            "slow down packet matching and invite confusion."
                        ),
                        remediation_cli=f"/ip firewall filter delete {b.index}",
                    )
                )
    return findings


def _check_mergeable(rules: list[FilterRule]) -> list[Finding]:
    """Adjacent rules that differ in at most one matcher and could be combined.

    Only adjacent (consecutive) pairs are considered: merging two rules that
    have other rules between them would reorder the policy and change
    semantics, so the safe, practical case is combining neighbours.
    """
    findings = []
    chains: dict[str, list[FilterRule]] = {}
    for rule in rules:
        chains.setdefault(rule.chain, []).append(rule)
    for chain, chain_rules in chains.items():
        for i in range(len(chain_rules) - 1):
            a, b = chain_rules[i], chain_rules[i + 1]
            if a.action is None or a.action != b.action:
                continue
            diff = _differing_matchers(a, b)
            if len(diff) != 1:
                continue
            dim = diff[0]
            findings.append(
                Finding(
                    severity="INFO",
                    rule_snippet=f"{a.raw}\n{b.raw}",
                    issue_title=f"Mergeable rules (differ only in {dim})",
                    description=(
                        f"Rules #{a.index} and #{b.index} (chain '{chain}', "
                        f"action '{a.action}') differ only in '{dim}'. They "
                        "can be combined into a single rule using the union "
                        "of that dimension, reducing the rule count and "
                        "simplifying the policy."
                    ),
                    remediation_cli=(
                        f"# combine into one rule with the union of {dim}:\n"
                        f"/ip firewall filter set {a.index} {dim}=<union>\n"
                        f"/ip firewall filter delete {b.index}"
                    ),
                )
            )
    return findings


def _check_performance(rules: list[FilterRule]) -> list[Finding]:
    """Rule-set complexity heuristics (performance / maintainability)."""
    findings = []
    total = len(rules)
    if total > PERF_RULES_TOTAL:
        findings.append(
            Finding(
                severity="LOW",
                rule_snippet=f"(total rules: {total})",
                issue_title="Filter rule set is too large",
                description=(
                    f"The filter set contains {total} rules (threshold: "
                    f"{PERF_RULES_TOTAL}). Very large rule sets increase packet "
                    "processing latency and make the policy hard to maintain. "
                    "Consider consolidating rules or using address/interface "
                    "lists."
                ),
                remediation_cli=(
                    "# consolidate rules or use lists; review for merges/duplicates"
                ),
            )
        )
    chains: dict[str, list[FilterRule]] = {}
    for rule in rules:
        chains.setdefault(rule.chain, []).append(rule)
    for chain, chain_rules in chains.items():
        if len(chain_rules) > PERF_RULES_PER_CHAIN:
            findings.append(
                Finding(
                    severity="LOW",
                    rule_snippet=f"(chain '{chain}' rules: {len(chain_rules)})",
                    issue_title=f"Chain '{chain}' has too many rules",
                    description=(
                        f"Chain '{chain}' has {len(chain_rules)} rules "
                        f"(threshold: {PERF_RULES_PER_CHAIN}). Order matters in a "
                        "chain; an overly long chain slows matching. Review the "
                        "ordering for correctness and consolidate where possible."
                    ),
                    remediation_cli=(
                        f"# review ordering in chain '{chain}' and consolidate"
                    ),
                )
            )
    return findings



def _check_excessive_permissions(rules: list[FilterRule]) -> list[Finding]:
    """Accept rules granting permission over extremely broad ranges."""
    findings = []
    for rule in rules:
        if rule.action != "accept":
            continue
        reasons = []
        if _is_broad_address(rule.param("src-address")):
            reasons.append("src-address is 0.0.0.0/0 (any source)")
        if _is_broad_address(rule.param("dst-address")):
            reasons.append("dst-address is 0.0.0.0/0 (any destination)")
        if _covers_all_ports(rule.param("dst-port")):
            reasons.append("dst-port covers nearly the entire port range")
        if not reasons:
            continue
        findings.append(
            Finding(
                severity="MEDIUM",
                rule_snippet=rule.raw,
                issue_title="Overly broad rule (permissive range)",
                description=(
                    "The rule grants permission over an extremely broad range: "
                    + "; ".join(reasons)
                    + ". Such rules are hard to audit and are a common source of "
                    "unintended access. Narrow the address or port ranges."
                ),
                remediation_cli=(
                    f"/ip firewall filter set {rule.index} <narrower-ranges>"
                ),
            )
        )
    return findings


def _check_spoofing(rules: list[FilterRule]) -> list[Finding]:
    """Accepting private sources on external (WAN) interfaces risks spoofing."""
    findings = []
    for rule in rules:
        if rule.action != "accept":
            continue
        in_list = rule.param("in-interface-list")
        if not in_list:
            continue
        names = {n.strip().upper() for n in in_list.split(",") if n.strip()}
        if not (names & EXTERNAL_INTERFACE_LISTS):
            continue
        src = rule.param("src-address")
        if src and _all_private(src):
            findings.append(
                Finding(
                    severity="MEDIUM",
                    rule_snippet=rule.raw,
                    issue_title="Private source accepted from external interface",
                    description=(
                        "The rule accepts traffic from a private source address "
                        "on an external WAN interface. An off-network attacker "
                        "can spoof that private source address and bypass the "
                        "rule, so the source cannot be trusted. Restrict the "
                        "rule to a trusted interface list or an address list."
                    ),
                    remediation_cli=(
                        f"/ip firewall filter set {rule.index} "
                        "in-interface-list=LAN,MGMT"
                    ),
                )
            )
    return findings


def _check_migration(rules: list[FilterRule]) -> list[Finding]:
    """Rules using legacy/deprecated parameter forms that should be modernised."""
    findings = []
    for rule in rules:
        if rule.param("log") and not rule.param("log-prefix"):
            findings.append(
                Finding(
                    severity="LOW",
                    rule_snippet=rule.raw,
                    issue_title="Logging rule without log-prefix",
                    description=(
                        "The rule enables logging without a log-prefix. Without a "
                        "unique prefix, log entries from different rules are "
                        "indistinguishable, complicating debugging and "
                        "diagnostics."
                    ),
                    remediation_cli=(
                        f'/ip firewall filter set {rule.index} '
                        f'log=yes log-prefix="RULE{rule.index}"'
                    ),
                )
            )
        if rule.action == "tarpit":
            findings.append(
                Finding(
                    severity="LOW",
                    rule_snippet=rule.raw,
                    issue_title="Rule uses deprecated tarpit action",
                    description=(
                        "The rule uses the tarpit action, which holds "
                        "connections open without processing them. It is rarely "
                        "needed in modern RouterOS; a simple drop with a comment "
                        "is usually preferable."
                    ),
                    remediation_cli=f"/ip firewall filter set {rule.index} action=drop",
                )
            )
    return findings



# --- точка входа детерминированного аудита -------------------------------------------


@dataclass(frozen=True)
class StaticAuditResult:
    """Результат детерминированного аудита."""

    findings: list[Finding]
    risk: RiskLevel
    rule_count: int


def run_static_audit(config_text: str, *, rules: list[FilterRule] | None = None) -> StaticAuditResult:
    """Запустить все детерминированные проверки и вычислить общий уровень риска.

    `rules` может быть передан, чтобы избежать повторного парсинга (например,
    когда тот же набор правил уже разобран для ML-слоя).
    """
    if rules is None:
        rules = parse_filter_rules(config_text)
    findings: list[Finding] = []
    if not rules:
        findings.append(
            Finding(
                severity="INFO",
                rule_snippet="(no /ip firewall filter rules found in the text)",
                issue_title="No firewall filter rules found",
                description=(
                    "The provided text contains no /ip firewall filter section "
                    "(or it is empty). There is nothing to audit: pass the full "
                    "router export."
                ),
                remediation_cli="# export the rules: /ip firewall filter print detail",
            )
        )
    findings.extend(_check_default_deny(rules))
    findings.extend(_check_mgmt_ports(rules))
    findings.extend(_check_dns_amplification(rules))
    findings.extend(_check_unconditional_accepts(rules))
    findings.extend(_check_shadowed_rules(rules))
    findings.extend(_check_no_explicit_src(rules))
    findings.extend(_check_shadowed_unreachable(rules))
    findings.extend(_check_duplicates(rules))
    findings.extend(_check_mergeable(rules))
    findings.extend(_check_excessive_permissions(rules))
    findings.extend(_check_spoofing(rules))
    findings.extend(_check_migration(rules))
    findings.extend(_check_performance(rules))
    findings.sort(key=lambda f: -RISK_RANK[f.severity])
    risk: RiskLevel = "LOW"
    for finding in findings:
        if RISK_RANK[finding.severity] > RISK_RANK[risk]:
            risk = finding.severity  # type: ignore[assignment]
    return StaticAuditResult(findings=findings, risk=risk, rule_count=len(rules))

