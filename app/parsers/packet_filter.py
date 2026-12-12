"""Парсер диалекта ``packet-filter``: pf-конфигурация FreeBSD/OPNsense.

«Packet filter» — это ``pf`` (packet filter) FreeBSD, на котором работают
OPNsense и pfSense. Это **не** часть MikroTik RouterOS: правила пишутся на
собственном синтаксисе (``pass``/``block`` + ``on``/``proto``/``from``/
``to``), а не как ``/ip firewall filter add chain=... action=...``.

Разбирается типовой ``/etc/pf.conf``::

    set skip on lo0
    set optimization normal
    ext_if="em0"            # переменные — подставляются в правила
    int_if="em1"
    lan_net="192.168.1.0/24"

    pass in on $int_if inet proto tcp from $lan_net to any port 22 keep state
    block in on $ext_if inet proto tcp from 10.0.0.0/8 to any log

Соответствие элементов pf узлам AST (единая онтология, см. :mod:`app.ast`):

    pass / block        -> rule/action (accept / drop)
    in / out            -> rule/chain ("in" / "out" / "in,out")
    on <iface>          -> match/{source|destination}/interface
    inet / inet6        -> match/other (name="af")
    proto <p>           -> match/protocol (name="protocol")
    from <addr>         -> match/source/address (name="src-address")
    to <addr>           -> match/destination/address (name="dst-address")
    from ... port <p>   -> match/source/port-range (name="src-port")
    to ... port <p>     -> match/destination/port-range (name="dst-port")
    flags / tag / ...   -> match/other (name=<ключ>, value=<значение>)
    log/quick/keep state-> rule/modifiers/modifier
    ! (отрицание)       -> negated=True на целевом узле
    comment "..."       -> rule/comment

Служебные строки (``set ...``, объявления переменных ``name=...``, ``table``,
``scrub``, ``antispoof``, ``match`` и т.п.) не являются правилами: они попадают
в ``meta`` (ключи ``variables``, ``set``, ``other``).
"""

from __future__ import annotations

import re
import shlex

from ..ast import ASTNode, NodeType, ParseResult, RuleAST

DIALECT = "packet-filter"

#: pf-действия -> единые названия действий
_ACTION_ALIASES: dict[str, str] = {"pass": "accept", "block": "drop"}

#: ключевые слова со значением (следующий токен) -> OTHER
_VALUE_KEYWORDS: frozenset[str] = frozenset(
    {"flags", "tag", "os", "priority", "modulate", "rtable"}
)

#: булевы ключевые слова-модификаторы правила (без аргумента)
_BOOL_MODIFIERS: frozenset[str] = frozenset({"quick", "pinned", "synproxy"})

#: булевы ключевые слова-условия (без аргумента)
_BOOL_MATCHERS: frozenset[str] = frozenset(
    {"round-robin", "urpf-safe", "allow-attached", "no-attach"}
)

_IS_RULE_RE = re.compile(r"(pass|block)\b")
_VARIABLE_RE = re.compile(r"^([A-Za-z0-9_.\-]+)\s*=\s*(.+)$")
_SET_VARIABLE_RE = re.compile(r"^set\s+([A-Za-z0-9_.\-]+)\s*=\s*(.+)$", re.I)


def _unquote(value: str) -> str:
    """Снять с значения внешние двойные кавычки (если они есть)."""
    value = value.strip()
    if len(value) >= 2 and value.startswith('"') and value.endswith('"'):
        return value[1:-1]
    return value


def _is_rule(line: str) -> bool:
    """Является ли строка правилом pf (``pass``/``block``)."""
    return _IS_RULE_RE.match(line) is not None


def _substitute(text: str, variables: dict[str, str]) -> str:
    """Подставить ``$var``-ссылки на объявленные переменные.

    Подставляются только целые ссылки ``$name`` (самые длинные — первыми);
    производные формы вроде ``$ext_if:10.0.0.1`` остаются как есть.
    """
    for name in sorted(variables, key=len, reverse=True):
        text = text.replace(f"${name}", variables[name])
    return text


def _tokenize(line: str) -> list[str]:
    """Разбить строку правила на токены (кавычки обрабатывает shlex)."""
    try:
        return shlex.split(line)
    except ValueError:
        return line.split()


def _build_rule(tokens: list[str], raw: str, comment: str | None) -> RuleAST | None:
    """Собрать RuleAST из токенов одного правила pf (``pass``/``block``)."""
    if not tokens:
        return None
    action = _ACTION_ALIASES.get(tokens[0].lower())
    if action is None:
        return None

    # направление (chain): в pf это in/out, а не цепочки INPUT/FORWARD/OUTPUT;
    # правило без явного направления действует в обе стороны.
    directions = {t.lower() for t in tokens[1:] if t.lower() in ("in", "out")}
    chain = "in,out" if not directions else ",".join(
        d for d in ("in", "out") if d in directions
    )

    root = ASTNode(type=NodeType.RULE)
    match = ASTNode(type=NodeType.MATCH)
    source = ASTNode(type=NodeType.SOURCE)
    destination = ASTNode(type=NodeType.DESTINATION)
    modifiers = ASTNode(type=NodeType.MODIFIERS)
    rule_comment = comment

    n = len(tokens)
    i = 1
    while i < n:
        low = tokens[i].lower()

        if low in ("in", "out"):  # направление уже учтено в chain
            i += 1
            continue
        if low == "on":
            i += 1
            neg = False
            if i < n and tokens[i] == "!":
                neg = True
                i += 1
            if i < n:
                group, name = (
                    ("destination", "out-interface")
                    if directions == {"out"}
                    else ("source", "in-interface")
                )
                (destination if group == "destination" else source).add(
                    ASTNode(type=NodeType.INTERFACE, name=name, value=tokens[i], negated=neg)
                )
                i += 1
            continue
        if low in ("inet", "inet6"):
            match.add(ASTNode(type=NodeType.OTHER, name="af", value=low))
            i += 1
            continue
        if low == "proto" and i + 1 < n:
            match.add(ASTNode(type=NodeType.PROTOCOL, name="protocol", value=tokens[i + 1]))
            i += 2
            continue
        if low == "from" and i + 1 < n:
            i += 1
            neg = False
            if i < n and tokens[i] == "!":
                neg = True
                i += 1
            source.add(ASTNode(type=NodeType.ADDRESS, name="src-address", value=tokens[i], negated=neg))
            i += 1
            if i < n and tokens[i].lower() == "port" and i + 1 < n:
                source.add(ASTNode(type=NodeType.PORT_RANGE, name="src-port", value=tokens[i + 1]))
                i += 2
            continue
        if low == "to" and i + 1 < n:
            i += 1
            neg = False
            if i < n and tokens[i] == "!":
                neg = True
                i += 1
            destination.add(ASTNode(type=NodeType.ADDRESS, name="dst-address", value=tokens[i], negated=neg))
            i += 1
            if i < n and tokens[i].lower() == "port" and i + 1 < n:
                destination.add(ASTNode(type=NodeType.PORT_RANGE, name="dst-port", value=tokens[i + 1]))
                i += 2
            continue
        if low == "log":
            value = None
            if i + 1 < n and tokens[i + 1] in ("(all)", "(matches)", "(bpf)"):
                value = tokens[i + 1].strip("()")
                i += 1
            modifiers.add(ASTNode(type=NodeType.MODIFIER, name="log", value=value))
            i += 1
            continue
        if low == "return":
            value = None
            if i + 1 < n and tokens[i + 1].startswith("("):
                value = tokens[i + 1].strip("()")
                i += 1
            modifiers.add(ASTNode(type=NodeType.MODIFIER, name="return", value=value))
            i += 1
            continue
        if low == "keep" and i + 1 < n and tokens[i + 1].lower() == "state":
            modifiers.add(ASTNode(type=NodeType.MODIFIER, name="keep-state"))
            i += 2
            continue
        if low == "no" and i + 1 < n and tokens[i + 1].lower() == "state":
            modifiers.add(ASTNode(type=NodeType.MODIFIER, name="keep-state", value="no"))
            i += 2
            continue
        if low == "comment" and i + 1 < n:
            rule_comment = tokens[i + 1]
            i += 2
            continue
        if low in _BOOL_MODIFIERS:
            modifiers.add(ASTNode(type=NodeType.MODIFIER, name=low))
            i += 1
            continue
        if low in _BOOL_MATCHERS:
            match.add(ASTNode(type=NodeType.OTHER, name=low))
            i += 1
            continue
        if low in _VALUE_KEYWORDS and i + 1 < n:
            match.add(ASTNode(type=NodeType.OTHER, name=low, value=tokens[i + 1]))
            i += 2
            continue
        # прочее (например, `set tos/dscp`) -> OTHER
        match.add(ASTNode(type=NodeType.OTHER, name=tokens[i], value=None))
        i += 1

    root.add(ASTNode(type=NodeType.CHAIN, name="chain", value=chain))
    if source.children:
        match.add(source)
    if destination.children:
        match.add(destination)
    if match.children:
        root.add(match)
    root.add(ASTNode(type=NodeType.ACTION, name="action", value=action))
    if modifiers.children:
        root.add(modifiers)
    if rule_comment is not None:
        root.add(ASTNode(type=NodeType.COMMENT, name="comment", value=rule_comment))

    return RuleAST(dialect=DIALECT, position=0, chain=chain, action=action, raw=raw, root=root)


def parse(config_text: str) -> ParseResult:
    """Разобрать pf-конфигурацию и вернуть список AST-правил."""
    variables: dict[str, str] = {}
    set_directives: list[str] = []
    other_lines: list[str] = []
    rules: list[RuleAST] = []
    pending_comment: str | None = None

    for raw in config_text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("#"):
            pending_comment = line.lstrip("#").strip()
            continue

        comment = pending_comment
        pending_comment = None
        low = line.lower()

        if low.startswith("set "):
            set_directives.append(line)
            if (m := _SET_VARIABLE_RE.match(line)):
                variables[m.group(1)] = _unquote(m.group(2))
            continue
        if (m := _VARIABLE_RE.match(line)) and not _is_rule(line):
            variables[m.group(1)] = _unquote(m.group(2))
            continue
        if _is_rule(line):
            tokens = _tokenize(_substitute(line, variables))
            rule = _build_rule(tokens, line, comment)
            if rule is not None:
                rules.append(rule)
            continue
        other_lines.append(line)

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
    return ParseResult(
        dialect=DIALECT,
        rules=rules,
        meta={
            "format": "pf.conf",
            "variables": variables,
            "set": set_directives,
            "other": other_lines,
        },
    )
