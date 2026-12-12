"""Парсер диалекта firewalld: rich-rules и zone-элементы (XML).

Поддерживаемые формы документа:

    <rule> ... </rule>                          (одна rich-rule)
    <rich><rule> ... </rule></rich>
    <firewall><zone name="public">
        <service name="ssh"/>                   (zone-level, implicit accept)
        <rich><rule> ... </rule></rich>
    </zone></firewall>

Правила в порядке документа становятся RuleAST:

* каждый ``<rule>`` (rich-rule) — RuleAST с действием из
  ``<action><drop|reject|accept|.../></action>`` (или ``<policy action=...>``);
* zone-level элементы (``<service>``, ``<port>``, ``<protocol>``,
  ``<icmp>``, ``<icmpv6>``, ``<masquerade>``, ``<forward-port>``) — правила
  с implicit-действием ``accept``;
* остальные zone-level элементы (``<module>``, ``<log>``, ``<interface>``,
  ``<ip>`` ...) не являются правилами — сохраняются в ``meta["zone_elements"]``
  (``<drop/>`` — как ``meta["default_action"]="drop"``).

Соответствие элементов узлам AST:

    <source address=...>     -> match/source/address (name="src-address")
    <destination address=...>-> match/destination/address (name="dst-address")
    <service name=...>       -> match/service
    <port port=.. protocol=..> -> match/destination/port-range (name="dst-port")
                                + match/protocol
    <protocol value=...>     -> match/protocol
    <icmp|icmpv6|icmpv6-type name=...> -> match/icmp (name="icmp-options")
    <policy action=...>      -> rule/action (по умолчанию "accept")
    <action><drop/></action> -> rule/action
    <log prefix=.. level=..> -> rule/modifiers/modifier
    <mac address=...>        -> match/other
    <masquerade|modprobe|counter|limit|reject|forward-port ...>
                             -> match/other (с атрибутом value)
    имя зоны                 -> rule/chain (значение "zone:<имя>" или "default")
"""

from __future__ import annotations

import xml.etree.ElementTree as ET

from ..ast import ASTNode, NodeType, ParseResult, RuleAST

DIALECT = "firewalld"

#: элементы rich-rule, уезжающие в match/other (без value)
_EMPTY_OTHERS: frozenset[str] = frozenset({"masquerade", "modprobe", "counter"})


def _element_attrs(elem: ET.Element) -> dict[str, str]:
    """Атрибуты элемента как dict (только непустые значения)."""
    return {k: v for k, v in elem.attrib.items() if v}


def _build_rule(rule_elem: ET.Element, chain: str | None) -> RuleAST:
    """Собрать RuleAST из одного ``<rule>``."""
    root = ASTNode(type=NodeType.RULE)
    chain_value = chain or "default"
    root.add(ASTNode(type=NodeType.CHAIN, name="chain", value=chain_value))
    match = ASTNode(type=NodeType.MATCH)
    source = ASTNode(type=NodeType.SOURCE)
    destination = ASTNode(type=NodeType.DESTINATION)
    modifiers = ASTNode(type=NodeType.MODIFIERS)
    action: str | None = None

    family = rule_elem.get("family")
    if family:
        modifiers.add(ASTNode(type=NodeType.MODIFIER, name="family", value=family))

    for elem in rule_elem:
        tag = elem.tag
        if tag == "source":
            attrs = _element_attrs(elem)
            if "address" in attrs:
                source.add(ASTNode(type=NodeType.ADDRESS, name="src-address", value=attrs["address"]))
            elif "mac" in attrs:
                source.add(ASTNode(type=NodeType.OTHER, name="mac", value=attrs["mac"]))
            continue
        if tag == "destination":
            attrs = _element_attrs(elem)
            if "address" in attrs:
                destination.add(ASTNode(type=NodeType.ADDRESS, name="dst-address", value=attrs["address"]))
            continue
        if tag == "service":
            name = elem.get("name")
            if name:
                match.add(ASTNode(type=NodeType.SERVICE, name="service", value=name))
            continue
        if tag == "port":
            port = elem.get("port")
            protocol = elem.get("protocol")
            if port:
                destination.add(ASTNode(type=NodeType.PORT_RANGE, name="dst-port", value=port))
            if protocol:
                match.add(ASTNode(type=NodeType.PROTOCOL, name="protocol", value=protocol))
            continue
        if tag == "protocol":
            value = elem.get("value")
            if value:
                match.add(ASTNode(type=NodeType.PROTOCOL, name="protocol", value=value))
            continue
        if tag in ("icmp", "icmpv6", "icmpv6-type"):
            name = elem.get("name")
            if name:
                match.add(ASTNode(type=NodeType.ICMP, name="icmp-options", value=name))
            continue
        if tag == "policy":
            action = (elem.get("action") or "accept").lower()
            continue
        if tag == "action":
            # <action><drop/></action>, <action><reject type=.../></action> ...
            child = elem[0] if len(elem) else None
            if child is not None:
                action = child.tag.lower()
                if child.tag == "reject" and child.get("type"):
                    match.add(ASTNode(type=NodeType.OTHER, name="reject", value=child.get("type")))
                elif child.tag == "mark" and child.get("set"):
                    modifiers.add(ASTNode(type=NodeType.MODIFIER, name="mark", value=child.get("set")))
            continue
        if tag == "log":
            attrs = _element_attrs(elem)
            modifiers.add(
                ASTNode(type=NodeType.MODIFIER, name="log", value=" ".join(f"{k}={v}" for k, v in attrs.items()))
            )
            continue
        if tag == "reject":
            match.add(ASTNode(type=NodeType.OTHER, name="reject", value=elem.get("type")))
            continue
        if tag == "limit":
            match.add(ASTNode(type=NodeType.OTHER, name="limit", value=elem.get("value")))
            continue
        if tag == "mac":
            address = elem.get("address")
            if address:
                match.add(ASTNode(type=NodeType.OTHER, name="mac", value=address))
            continue
        if tag == "set":
            name = elem.get("name")
            if name:
                match.add(ASTNode(type=NodeType.OTHER, name="set", value=name))
            continue
        if tag in _EMPTY_OTHERS or tag == "forward-port":
            attrs = _element_attrs(elem)
            match.add(ASTNode(type=NodeType.OTHER, name=tag, value=" ".join(f"{k}={v}" for k, v in attrs.items()) or None))
            continue
        # неизвестный элемент — сохраняем как other, не теряя данных
        match.add(ASTNode(type=NodeType.OTHER, name=tag, value=None))

    if source.children:
        match.add(source)
    if destination.children:
        match.add(destination)
    if match.children:
        root.add(match)
    # канонический порядок детей rule: chain → match → action → modifiers
    if action is not None:
        root.add(ASTNode(type=NodeType.ACTION, name="action", value=action))
    if modifiers.children:
        root.add(modifiers)

    return RuleAST(dialect=DIALECT, position=0, chain=chain_value, action=action, raw="", root=root)


#: zone-level элементы, эквивалентные implicit-accept правилу
_ZONE_RULE_TAGS: frozenset[str] = frozenset(
    {"service", "port", "protocol", "icmp", "icmpv6", "masquerade", "forward-port"}
)


def _build_zone_rule(elem: ET.Element, chain: str | None) -> RuleAST:
    """Собрать implicit-accept RuleAST из zone-level элемента."""
    tag = elem.tag
    chain_value = chain or "default"
    root = ASTNode(type=NodeType.RULE)
    root.add(ASTNode(type=NodeType.CHAIN, name="chain", value=chain_value))
    match = ASTNode(type=NodeType.MATCH)
    destination = ASTNode(type=NodeType.DESTINATION)

    if tag == "service":
        name = elem.get("name")
        if name:
            match.add(ASTNode(type=NodeType.SERVICE, name="service", value=name))
    elif tag == "port":
        port, protocol = elem.get("port"), elem.get("protocol")
        if port:
            destination.add(ASTNode(type=NodeType.PORT_RANGE, name="dst-port", value=port))
        if protocol:
            match.add(ASTNode(type=NodeType.PROTOCOL, name="protocol", value=protocol))
    elif tag == "protocol":
        value = elem.get("value")
        if value:
            match.add(ASTNode(type=NodeType.PROTOCOL, name="protocol", value=value))
    elif tag in ("icmp", "icmpv6"):
        name = elem.get("name")
        if name:
            match.add(ASTNode(type=NodeType.ICMP, name="icmp-options", value=name))
    elif tag in ("masquerade", "forward-port"):
        attrs = _element_attrs(elem)
        match.add(
            ASTNode(
                type=NodeType.OTHER,
                name=tag,
                value=" ".join(f"{k}={v}" for k, v in attrs.items()) or None,
            )
        )

    if destination.children:
        match.add(destination)
    if match.children:
        root.add(match)
    root.add(ASTNode(type=NodeType.ACTION, name="action", value="accept"))

    return RuleAST(
        dialect=DIALECT,
        position=0,
        chain=chain_value,
        action="accept",
        raw=ET.tostring(elem, encoding="unicode"),
        root=root,
    )


def parse(config_text: str) -> ParseResult:
    """Разобрать XML firewalld и вернуть список AST-правил."""
    try:
        doc = ET.fromstring(config_text)
    except ET.ParseError as exc:
        raise ValueError(f"firewalld: некорректный XML: {exc}") from exc

    chain: str | None = None
    zone: ET.Element | None = None
    if doc.tag == "firewall":
        zone = doc.find("zone")
        if zone is not None and zone.get("name"):
            chain = f"zone:{zone.get('name')}"
    elif doc.tag == "zone" and doc.get("name"):
        chain = f"zone:{doc.get('name')}"
        zone = doc

    #: (RuleAST, исходный XML-элемент) — порядок документа
    collected: list[tuple[RuleAST, ET.Element]] = []
    zone_meta: dict[str, object] = {}

    if zone is not None:
        # Порядок документа: zone-level элементы (implicit accept)
        # и rich-rules внутри <rich>.
        for elem in zone:
            if elem.tag == "rich":
                for rule_elem in elem.findall("rule"):
                    collected.append((_build_rule(rule_elem, chain), rule_elem))
            elif elem.tag in _ZONE_RULE_TAGS:
                collected.append((_build_zone_rule(elem, chain), elem))
            elif elem.tag == "drop":
                zone_meta["default_action"] = "drop"
            else:
                attrs = _element_attrs(elem)
                zone_meta.setdefault("zone_elements", []).append(
                    " ".join([elem.tag, *(f"{k}={v}" for k, v in attrs.items())])
                )
    else:
        rule_elems = list(doc.iter("rule"))
        if not rule_elems and doc.tag == "rule":
            rule_elems = [doc]
        for elem in rule_elems:
            collected.append((_build_rule(elem, chain), elem))

    rules = [
        built.model_copy(update={"position": index, "raw": ET.tostring(elem, encoding="unicode")})
        for index, (built, elem) in enumerate(collected)
    ]

    meta: dict = {"zone": chain.split(":", 1)[1] if chain else None}
    meta.update(zone_meta)
    return ParseResult(dialect=DIALECT, rules=rules, meta=meta)
