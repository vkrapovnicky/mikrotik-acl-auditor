"""Парсер диалекта iptables: вывод ``iptables-save`` / ``iptables-restore``.

Формат:

    *filter
    :INPUT DROP [0:0]
    :FORWARD DROP [0:0]
    :OUTPUT ACCEPT [0:0]
    -A INPUT -s 10.0.0.0/8 -p tcp --dport 22 -m conntrack --ctstate NEW -j ACCEPT
    -A INPUT -i eth0 -m state --state ESTABLISHED,RELATED -j ACCEPT
    -A INPUT ! -d 127.0.0.1 -p icmp -j DROP
    -A INPUT -m multiport --dports 80,443 -p tcp -j ACCEPT
    -A INPUT -m comment --comment "ssh from lab" -p tcp --dport 22 -j ACCEPT
    COMMIT

Разбираются правила цепочек (строки ``-A``/``-I``); строки ``:CHAIN
POLICY`` попадают в ``meta['chain_policies']`` (политика = implicit
default action), ``*table`` — в ``meta['table']``.

Соответствие опций узлам AST:

    -s/--sport/-i        -> match/source/{address,port-range,interface}
    -d/--dport/-o        -> match/destination/{address,port-range,interface}
    -p                   -> match/protocol
    -m state --state,
    -m conntrack --ctstate -> match/state (value в нижнем регистре)
    --icmp-type,
    --icmpv6-type        -> match/icmp (name="icmp-options")
    -m multiport         -> match/{source,destination}/port-range (по одному на порт)
    -m comment --comment -> rule/comment
    ! (отрицание)        -> negated=True на целевом узле
    -j TARGET            -> rule/action (ACCEPT->accept, DROP->drop, REJECT->reject)
    INPUT/FORWARD/OUTPUT -> chain (нормализовано в нижний регистр)
    прочие опции         -> match/other (нормализованное имя, без дефисов)

Канонический порядок детей rule: chain → match → action → comment;
имена узлов — канонические (см. модуль app.ast).
"""

from __future__ import annotations

import re
import shlex

from ..ast import ASTNode, NodeType, ParseResult, RuleAST

DIALECT = "iptables"

_TABLE_RE = re.compile(r"^\*([a-z0-9_-]+)\s*$")
_POLICY_RE = re.compile(r"^:([A-Za-z0-9_:-]+)\s+([A-Z]+)\s+\[\d+:\d+\]\s*$")

#: iptables-цели -> единые названия действий
_TARGET_ALIASES: dict[str, str] = {
    "ACCEPT": "accept",
    "DROP": "drop",
    "REJECT": "reject",
}

#: встроенные цепочки -> канонический нижний регистр (как в RouterOS)
_BUILTIN_CHAINS: dict[str, str] = {
    "INPUT": "input",
    "FORWARD": "forward",
    "OUTPUT": "output",
}

#: опции модулей, имеющие значение (остальные модули -> other)
_KNOWN_MODULE_OPTIONS: dict[str, tuple[str, ...]] = {
    "state": ("--state",),
    "conntrack": ("--ctstate",),
    "comment": ("--comment",),
    "multiport": ("--sports", "--dports"),
    "addrmatch": ("--src-address", "--dst-address"),
}


def _add_to_group(group: ASTNode, node: ASTNode) -> None:
    """Добавить условие в группу source/destination."""
    group.add(node)


def _build_rule(tokens: list[str], raw: str) -> RuleAST | None:
    """Собрать RuleAST из токенов одной строки ``-A``/``-I``."""
    if len(tokens) < 2:
        return None
    # встроенные цепочки — в канонический нижний регистр,
    # пользовательские (DROP_LOG и т.п.) сохраняются как есть
    chain = _BUILTIN_CHAINS.get(tokens[1], tokens[1])
    root = ASTNode(type=NodeType.RULE)
    root.add(ASTNode(type=NodeType.CHAIN, name="chain", value=chain))
    match = ASTNode(type=NodeType.MATCH)
    source = ASTNode(type=NodeType.SOURCE)
    destination = ASTNode(type=NodeType.DESTINATION)
    comment: str | None = None
    action: str | None = None
    pending_neg = False
    module: str | None = None

    n = len(tokens)
    i = 2
    while i < n:
        tok = tokens[i]
        if tok == "!":
            pending_neg = True
            i += 1
            continue
        if tok == "-j" and i + 1 < n:
            target = tokens[i + 1]
            action = _TARGET_ALIASES.get(target, target)
            i += 2
            pending_neg = False
            continue
        if tok in ("-s", "--src-ip") and i + 1 < n:
            _add_to_group(source, ASTNode(type=NodeType.ADDRESS, name="src-address", value=tokens[i + 1], negated=pending_neg))
            i += 2
            pending_neg = False
            continue
        if tok in ("-d", "--dst-ip") and i + 1 < n:
            _add_to_group(destination, ASTNode(type=NodeType.ADDRESS, name="dst-address", value=tokens[i + 1], negated=pending_neg))
            i += 2
            pending_neg = False
            continue
        if tok == "-p" and i + 1 < n:
            match.add(ASTNode(type=NodeType.PROTOCOL, name="protocol", value=tokens[i + 1], negated=pending_neg))
            i += 2
            pending_neg = False
            continue
        if tok == "--sport" and i + 1 < n:
            _add_to_group(source, ASTNode(type=NodeType.PORT_RANGE, name="src-port", value=tokens[i + 1], negated=pending_neg))
            i += 2
            pending_neg = False
            continue
        if tok == "--dport" and i + 1 < n:
            _add_to_group(destination, ASTNode(type=NodeType.PORT_RANGE, name="dst-port", value=tokens[i + 1], negated=pending_neg))
            i += 2
            pending_neg = False
            continue
        if tok == "-i" and i + 1 < n:
            _add_to_group(source, ASTNode(type=NodeType.INTERFACE, name="in-interface", value=tokens[i + 1], negated=pending_neg))
            i += 2
            pending_neg = False
            continue
        if tok == "-o" and i + 1 < n:
            _add_to_group(destination, ASTNode(type=NodeType.INTERFACE, name="out-interface", value=tokens[i + 1], negated=pending_neg))
            i += 2
            pending_neg = False
            continue
        if tok == "-m" and i + 1 < n:
            module = tokens[i + 1]
            i += 2
            continue
        if module is not None:
            if tok == "--state" and module == "state" and i + 1 < n:
                match.add(ASTNode(type=NodeType.STATE, name="connection-state", value=tokens[i + 1].lower()))
                i += 2
                module = None
                continue
            if tok == "--ctstate" and module == "conntrack" and i + 1 < n:
                match.add(ASTNode(type=NodeType.STATE, name="connection-state", value=tokens[i + 1].lower()))
                i += 2
                module = None
                continue
            if tok == "--comment" and module == "comment" and i + 1 < n:
                comment = tokens[i + 1]
                i += 2
                module = None
                continue
            if module == "multiport" and tok in ("--sports", "--dports") and i + 1 < n:
                group = source if tok == "--sports" else destination
                port_name = "src-port" if tok == "--sports" else "dst-port"
                for part in tokens[i + 1].split(","):
                    part = part.strip()
                    if part:
                        _add_to_group(group, ASTNode(type=NodeType.PORT_RANGE, name=port_name, value=part))
                i += 2
                module = None
                continue
            if module == "addrmatch" and tok in ("--src-address", "--dst-address") and i + 1 < n:
                group = source if tok == "--src-address" else destination
                _add_to_group(group, ASTNode(type=NodeType.ADDRESS, name=tok.lstrip("-"), value=tokens[i + 1]))
                i += 2
                module = None
                continue
            known = _KNOWN_MODULE_OPTIONS.get(module)
            if known is not None and tok in known and i + 1 < n:
                match.add(ASTNode(type=NodeType.OTHER, name=tok.lstrip("-"), value=tokens[i + 1]))
                i += 2
                module = None
                continue
        if tok.startswith("--"):
            name, _, value = tok.partition("=")
            step = 1
            if i + 1 < n and not tokens[i + 1].startswith("-"):
                value = tokens[i + 1]
                step = 2
            if name in ("--icmp-type", "--icmpv6-type"):
                match.add(ASTNode(type=NodeType.ICMP, name="icmp-options", value=value))
            else:
                match.add(ASTNode(type=NodeType.OTHER, name=name.lstrip("-"), value=value))
            i += step
            continue
        if tok.startswith("-"):
            match.add(ASTNode(type=NodeType.OTHER, name=tok.lstrip("-"), value=None))
            i += 1
            continue
        i += 1  # голый токен без ключа — артефакт, пропускаем

    if source.children:
        match.add(source)
    if destination.children:
        match.add(destination)
    if match.children:
        root.add(match)
    if action is not None:
        root.add(ASTNode(type=NodeType.ACTION, name="action", value=action))
    if comment is not None:
        root.add(ASTNode(type=NodeType.COMMENT, name="comment", value=comment))

    return RuleAST(dialect=DIALECT, position=0, chain=chain, action=action, raw=raw, root=root)


def parse(config_text: str) -> ParseResult:
    """Разобрать вывод iptables-save и вернуть список AST-правил."""
    rules: list[RuleAST] = []
    meta: dict = {"table": None, "chain_policies": {}}
    for raw in config_text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line == "COMMIT":
            continue
        if (m := _TABLE_RE.match(line)):
            meta["table"] = m.group(1)
            continue
        if (m := _POLICY_RE.match(line)):
            meta["chain_policies"][m.group(1)] = m.group(2)
            continue
        if not line.startswith("-"):
            continue
        try:
            tokens = shlex.split(line)
        except ValueError:
            tokens = line.split()
        if not tokens or tokens[0] not in ("-A", "-I"):
            continue  # -N/-P/-X — объявления цепочек, не правила
        rule = _build_rule(tokens, line)
        if rule is not None:
            rules.append(rule)

    # position пересобирается: 0-based порядковый номер в документе
    rules = [
        RuleAST(
            dialect=DIALECT,
            position=index,
            chain=rule.chain,
            action=rule.action,
            raw=rule.raw,
            root=rule.root,
        )
        for index, rule in enumerate(rules)
    ]
    return ParseResult(dialect=DIALECT, rules=rules, meta=meta)

