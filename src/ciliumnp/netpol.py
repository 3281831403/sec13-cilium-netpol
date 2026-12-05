"""Cilium network policy review: endpoint selection, peers, ports and L7."""

from __future__ import annotations

ERROR = "invalid network policy"
STAGES = ("parse", "select", "peers", "ports", "http", "verdict")
PROTOCOLS = ("TCP", "UDP", "SCTP")
METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")
OPERATORS = ("In", "NotIn", "Exists", "DoesNotExist")
MAX_RULES = 6
MAX_PEERS = 4
MAX_PORTS = 4
MAX_HTTP = 4
MAX_LABELS = 4
MAX_EXPRESSIONS = 3
MAX_VALUES = 4
WILDCARD = "*"


def _label(value, limit=63):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _labels(raw):
    if not isinstance(raw, dict) or len(raw) > MAX_LABELS:
        raise ValueError(ERROR)
    clean = {}
    for key, value in raw.items():
        clean[_label(key, 63)] = _label(value, 63)
    return clean


def _selector(raw):
    if not isinstance(raw, dict) or not set(raw) <= {"matchLabels", "matchExpressions"}:
        raise ValueError(ERROR)
    labels = _labels(raw.get("matchLabels", {}))
    expressions = []
    for item in raw.get("matchExpressions", []):
        if not isinstance(item, dict) or set(item) != {"key", "operator", "values"}:
            raise ValueError(ERROR)
        operator = item["operator"]
        if operator not in OPERATORS:
            raise ValueError(ERROR)
        values = []
        for value in item["values"]:
            text = _label(value, 63)
            if text in values:
                raise ValueError(ERROR)
            values.append(text)
        if operator in ("In", "NotIn") and not values:
            raise ValueError(ERROR)
        if operator in ("Exists", "DoesNotExist") and values:
            raise ValueError(ERROR)
        if len(values) > MAX_VALUES:
            raise ValueError(ERROR)
        expressions.append({"key": _label(item["key"], 63), "operator": operator, "values": values})
    if len(expressions) > MAX_EXPRESSIONS:
        raise ValueError(ERROR)
    return {"matchLabels": labels, "matchExpressions": expressions}


def _port(raw):
    if isinstance(raw, bool):
        raise ValueError(ERROR)
    if isinstance(raw, int):
        if not 1 <= raw <= 65535:
            raise ValueError(ERROR)
        return raw
    text = _label(raw, 9)
    parts = text.split("-")
    if len(parts) != 2 or not parts[0].isdigit() or not parts[1].isdigit():
        raise ValueError(ERROR)
    low = int(parts[0])
    high = int(parts[1])
    if not 1 <= low <= high <= 65535:
        raise ValueError(ERROR)
    return (low, high)


def _http(raw):
    if not isinstance(raw, dict) or not set(raw) <= {"method", "path", "host"}:
        raise ValueError(ERROR)
    if "method" not in raw or "path" not in raw:
        raise ValueError(ERROR)
    if raw["method"] not in METHODS:
        raise ValueError(ERROR)
    path = _label(raw["path"], 96)
    if not path.startswith("/"):
        raise ValueError(ERROR)
    if path.count(WILDCARD) > 1 or (WILDCARD in path and not path.endswith(WILDCARD)):
        raise ValueError(ERROR)
    entry = {"method": raw["method"], "path": path}
    if "host" in raw:
        entry["host"] = _label(raw["host"], 96)
    return entry


def profile():
    """Report the policy vocabulary and the rule budgets."""
    return {
        "stages": list(STAGES),
        "protocols": list(PROTOCOLS),
        "methods": list(METHODS),
        "operators": list(OPERATORS),
        "max_rules": MAX_RULES,
        "max_ports": MAX_PORTS,
        "max_http": MAX_HTTP,
    }


def _parse_ports(raw):
    ports = []
    for item in raw:
        if not isinstance(item, dict) or not set(item) <= {"port", "protocol", "http"}:
            raise ValueError(ERROR)
        if "port" not in item or "protocol" not in item:
            raise ValueError(ERROR)
        if item["protocol"] not in PROTOCOLS:
            raise ValueError(ERROR)
        entry = {"port": _port(item["port"]), "protocol": item["protocol"]}
        if "http" in item:
            rules = []
            for rule in item["http"]:
                if len(rules) >= MAX_HTTP:
                    raise ValueError(ERROR)
                rules.append(_http(rule))
            if not rules:
                raise ValueError(ERROR)
            entry["http"] = rules
        ports.append(entry)
    if len(ports) > MAX_PORTS:
        raise ValueError(ERROR)
    return ports


def _parse_rule(raw, direction):
    if not isinstance(raw, dict):
        raise ValueError(ERROR)
    peer_key = "fromEndpoints" if direction == "ingress" else "toEndpoints"
    other = "toEndpoints" if direction == "ingress" else "fromEndpoints"
    fields = {peer_key, "toPorts", "deny"}
    if not set(raw) <= fields or other in raw:
        raise ValueError(ERROR)
    deny = raw.get("deny", False)
    if not isinstance(deny, bool):
        raise ValueError(ERROR)
    peers = []
    for item in raw.get(peer_key, []):
        if len(peers) >= MAX_PEERS:
            raise ValueError(ERROR)
        peers.append(_selector(item))
    ports = _parse_ports(raw.get("toPorts", []))
    return {"peers": peers, "ports": ports, "deny": deny}


def parse_policy(document):
    """Validate one network policy and normalize both directions."""
    if not isinstance(document, dict):
        raise ValueError(ERROR)
    if set(document) != {"name", "endpointSelector", "ingress", "egress", "enableDefaultDeny"}:
        raise ValueError(ERROR)
    selector = _selector(document["endpointSelector"])
    rules = {}
    for direction in ("ingress", "egress"):
        body = document[direction]
        if not isinstance(body, list) or len(body) > MAX_RULES:
            raise ValueError(ERROR)
        rules[direction] = [_parse_rule(item, direction) for item in body]
    flags = document["enableDefaultDeny"]
    if not isinstance(flags, dict) or set(flags) != {"ingress", "egress"}:
        raise ValueError(ERROR)
    if not isinstance(flags["ingress"], bool) or not isinstance(flags["egress"], bool):
        raise ValueError(ERROR)
    return {
        "state": "parsed",
        "stage": "parse",
        "stages": list(STAGES[:1]),
        "name": _label(document["name"], 63),
        "selector": selector,
        "rules": rules,
        "defaultDeny": {"ingress": flags["ingress"], "egress": flags["egress"]},
    }


def _expression_match(labels, item):
    key = item["key"]
    if item["operator"] == "In":
        return key in labels and labels[key] in item["values"]
    if item["operator"] == "NotIn":
        return key in labels and labels[key] not in item["values"]
    if item["operator"] == "Exists":
        return key in labels
    return key not in labels


def _matches(labels, selector):
    checks = []
    for key, value in selector["matchLabels"].items():
        checks.append(labels.get(key) == value)
    for item in selector["matchExpressions"]:
        checks.append(_expression_match(labels, item))
    return all(checks)


def select_endpoints(policy, endpoints):
    """Return the endpoints the policy selector applies to, in name order."""
    if policy.get("state") != "parsed":
        return policy
    if not isinstance(endpoints, list) or not endpoints:
        raise ValueError(ERROR)
    names = []
    for item in endpoints:
        if not isinstance(item, dict) or set(item) != {"name", "labels"}:
            raise ValueError(ERROR)
        labels = _labels(item["labels"])
        if _matches(labels, policy["selector"]):
            names.append(_label(item["name"], 63))
    if len(set(names)) != len(names):
        raise ValueError(ERROR)
    if not names:
        return {
            "state": "unselected",
            "stage": "select",
            "reason": "not_selected",
            "stages": list(STAGES[:2]),
            "matches": [],
        }
    state = dict(policy)
    state["state"] = "selected"
    state["stage"] = "select"
    state["stages"] = list(STAGES[:2])
    state["matches"] = sorted(names)
    return state


def peer_match(rules, labels):
    """Return the rule indexes whose L3 peers accept the given labels."""
    if not isinstance(rules, list) or not isinstance(labels, dict):
        raise ValueError(ERROR)
    picked = []
    for index, rule in enumerate(rules):
        if not rule["peers"]:
            picked.append(index)
            continue
        for selector in rule["peers"]:
            if _matches(labels, selector):
                picked.append(index)
                break
    return picked


def _entry_match(entry, port, protocol):
    if entry["protocol"] != protocol:
        return False
    target = entry["port"]
    if isinstance(target, int):
        return target == port
    low, high = target
    return low <= port <= high


def match_ports(rule, port, protocol):
    """Decide whether one rule covers the requested port and protocol."""
    if not isinstance(rule, dict) or "ports" not in rule:
        raise ValueError(ERROR)
    if not isinstance(port, int) or isinstance(port, bool):
        raise ValueError(ERROR)
    if not 1 <= port <= 65535:
        raise ValueError(ERROR)
    if protocol not in PROTOCOLS:
        raise ValueError(ERROR)
    if not rule["ports"]:
        return True
    return any(_entry_match(entry, port, protocol) for entry in rule["ports"])


def match_http(rule, port, protocol, request):
    """Decide whether one rule covers the requested L7 request."""
    if not isinstance(rule, dict) or "ports" not in rule:
        raise ValueError(ERROR)
    if not isinstance(port, int) or isinstance(port, bool):
        raise ValueError(ERROR)
    layers = [
        entry for entry in rule["ports"] if "http" in entry and _entry_match(entry, port, protocol)
    ]
    if not layers:
        return True
    if not isinstance(request, dict) or not set(request) <= {"method", "path", "host"}:
        return False
    if "method" not in request or "path" not in request:
        return False
    for entry in layers:
        for pattern in entry["http"]:
            if pattern["method"] != request["method"]:
                continue
            path = pattern["path"]
            if path.endswith(WILDCARD):
                if not request["path"].startswith(path[:-1]):
                    continue
            elif path != request["path"]:
                continue
            if "host" in pattern and pattern["host"] != request.get("host"):
                continue
            return True
    return False


def _decision(allowed, reason, rule, policy_name, direction, flow):
    return {
        "state": "allowed" if allowed else "denied",
        "stage": "verdict",
        "reason": reason,
        "stages": list(STAGES),
        "allowed": allowed,
        "policy": policy_name,
        "direction": direction,
        "rule": rule,
        "port": flow["port"],
        "protocol": flow["protocol"],
        "path": flow["http"]["path"] if flow["http"] else "",
    }


def _skipped(reason):
    return {
        "state": "skipped",
        "stage": "select",
        "reason": reason,
        "stages": list(STAGES[:2]),
        "allowed": False,
        "policy": "",
        "direction": "",
        "rule": -1,
        "port": 0,
        "protocol": "",
        "path": "",
    }


def run_flow(policy, endpoints, flow):
    """Drive parse, select, peers, ports, http and verdict over one flow."""
    if not isinstance(flow, dict):
        raise ValueError(ERROR)
    if set(flow) != {"source", "destination", "port", "protocol", "http"}:
        raise ValueError(ERROR)
    for side in ("source", "destination"):
        node = flow[side]
        if not isinstance(node, dict) or set(node) != {"name", "labels"}:
            raise ValueError(ERROR)
    try:
        parsed = parse_policy(policy)
    except ValueError:
        return _reject("parse", "malformed_policy")
    try:
        selected = select_endpoints(parsed, endpoints)
    except ValueError:
        return _reject("select", "endpoint_mismatch")
    if selected["state"] == "unselected":
        return _skipped("not_selected")
    names = set(selected["matches"])
    if flow["destination"]["name"] in names:
        direction = "ingress"
        peer = flow["source"]["labels"]
    elif flow["source"]["name"] in names:
        direction = "egress"
        peer = flow["destination"]["labels"]
    else:
        return _skipped("endpoint_not_listed")
    rules = parsed["rules"][direction]
    try:
        candidates = peer_match(rules, peer)
    except ValueError:
        return _reject("peers", "peer_mismatch")
    try:
        candidates = [index for index in candidates if match_ports(rules[index], flow["port"], flow["protocol"])]
    except ValueError:
        return _reject("ports", "port_mismatch")
    try:
        matched = [
            index
            for index in candidates
            if match_http(rules[index], flow["port"], flow["protocol"], flow["http"])
        ]
    except ValueError:
        return _reject("http", "http_mismatch")
    denied_rules = [index for index in matched if rules[index]["deny"]]
    if denied_rules:
        return _decision(False, "deny_rule", denied_rules[0], parsed["name"], direction, flow)
    allowed_rules = [index for index in matched if not rules[index]["deny"]]
    if allowed_rules:
        return _decision(True, "allowed", allowed_rules[0], parsed["name"], direction, flow)
    if parsed["defaultDeny"][direction]:
        return _decision(False, "default_deny", -1, parsed["name"], direction, flow)
    return _decision(True, "default_allow", -1, parsed["name"], direction, flow)


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "policy": "",
        "direction": "",
        "rule": -1,
        "port": 0,
        "protocol": "",
        "path": "",
    }
