"""Public acceptance tests for Cilium policy review."""

from __future__ import annotations

import pytest

from ciliumnp import (
    STAGES,
    match_http,
    match_ports,
    parse_policy,
    peer_match,
    profile,
    run_flow,
    select_endpoints,
)

WEB = {"name": "web", "labels": {"app": "web", "tier": "prod"}}
DB = {"name": "db", "labels": {"app": "db", "tier": "prod"}}
DEV = {"name": "dev", "labels": {"app": "web", "tier": "dev"}}
CLIENT = {"name": "client", "labels": {"app": "frontend", "tier": "prod"}}
BATCH = {"name": "batch", "labels": {"app": "batch", "tier": "dev"}}
ENDPOINTS = [WEB, DB, DEV, BATCH]


def selector(labels=None, expressions=None):
    body = {}
    if labels is not None:
        body["matchLabels"] = dict(labels)
    if expressions is not None:
        body["matchExpressions"] = list(expressions)
    return body


def peer(labels):
    return {"matchLabels": dict(labels)}


def port(value, protocol="TCP", http=None):
    body = {"port": value, "protocol": protocol}
    if http is not None:
        body["http"] = list(http)
    return body


def http(method="GET", path="/api/*", host=None):
    body = {"method": method, "path": path}
    if host is not None:
        body["host"] = host
    return body


def rule(peers=None, ports=None, deny=False, direction="ingress"):
    body = {"deny": deny}
    body["fromEndpoints" if direction == "ingress" else "toEndpoints"] = list(peers or [])
    if ports is not None:
        body["toPorts"] = list(ports)
    return body


def policy(ingress=None, egress=None, endpoint_selector=None, default_deny=True):
    return {
        "name": "app-policy",
        "endpointSelector": endpoint_selector or {"matchLabels": {"app": "web"}},
        "ingress": list(ingress or []),
        "egress": list(egress or []),
        "enableDefaultDeny": {"ingress": default_deny, "egress": default_deny},
    }


def flow(src=None, dst=None, port_number=80, protocol="TCP", request=None):
    return {
        "source": dict(src or CLIENT),
        "destination": dict(dst or WEB),
        "port": port_number,
        "protocol": protocol,
        "http": request,
    }


def test_profile_and_selector_matching():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["protocols"] == ["TCP", "UDP", "SCTP"]
    assert front["methods"] == ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]
    assert front["max_rules"] == 6 and front["max_http"] == 4

    parsed = parse_policy(policy(ingress=[rule(peers=[peer({"app": "frontend"})], ports=[port(80)])]))
    assert parsed["state"] == "parsed" and parsed["stages"] == list(STAGES[:1])

    both = parse_policy(policy(endpoint_selector={"matchLabels": {"app": "web", "tier": "prod"}}))
    assert select_endpoints(both, ENDPOINTS)["matches"] == ["web"]

    narrow = parse_policy(policy(endpoint_selector={"matchLabels": {"app": "web"}}))
    assert select_endpoints(narrow, ENDPOINTS)["matches"] == ["dev", "web"]

    expr = parse_policy(
        policy(endpoint_selector={"matchExpressions": [{"key": "tier", "operator": "In", "values": ["prod"]}]})
    )
    assert select_endpoints(expr, ENDPOINTS)["matches"] == ["db", "web"]

    missing = parse_policy(policy(endpoint_selector={"matchExpressions": [{"key": "zone", "operator": "Exists", "values": []}]}))
    assert select_endpoints(missing, ENDPOINTS)["state"] == "unselected"

    with pytest.raises(ValueError):
        parse_policy(policy(ingress=[rule(ports=[port(80, "HTTP")])]))

    with pytest.raises(ValueError):
        parse_policy(policy(ingress=[rule(ports=[port("90-80")])]))

    with pytest.raises(ValueError):
        parse_policy(policy(ingress=[rule(ports=[port(80, http=[http(method="FETCH")])])]))


def test_peer_match_and_port_ranges():
    rules = parse_policy(
        policy(
            ingress=[
                rule(peers=[peer({"app": "frontend"})], ports=[port("80-90")]),
                rule(ports=[port(443, "TCP")]),
            ]
        )
    )["rules"]["ingress"]
    assert peer_match(rules, {"app": "frontend", "tier": "prod"}) == [0, 1]
    assert peer_match(rules, {"app": "other"}) == [1]

    assert match_ports(rules[0], 85, "TCP") is True
    assert match_ports(rules[0], 79, "TCP") is False
    assert match_ports(rules[0], 85, "UDP") is False
    assert match_ports(rules[1], 443, "TCP") is True
    assert match_ports(rules[1], 443, "UDP") is False
    assert match_ports(rules[0], 8080, "TCP") is False


def test_l7_http_matching():
    rules = parse_policy(
        policy(
            ingress=[
                rule(
                    peers=[peer({"app": "frontend"})],
                    ports=[port(80, http=[http("GET", "/api/*", "api.example.test"), http("POST", "/login")])],
                )
            ]
        )
    )["rules"]["ingress"]

    assert match_http(rules[0], 80, "TCP", {"method": "GET", "path": "/api/items", "host": "api.example.test"}) is True
    assert match_http(rules[0], 80, "TCP", {"method": "POST", "path": "/login", "host": "api.example.test"}) is True
    assert match_http(rules[0], 80, "TCP", {"method": "DELETE", "path": "/api/items", "host": "api.example.test"}) is False
    assert match_http(rules[0], 80, "TCP", {"method": "GET", "path": "/api", "host": "api.example.test"}) is False
    assert match_http(rules[0], 80, "TCP", {"method": "GET", "path": "/api/items", "host": "other.example.test"}) is False
    assert match_http(rules[0], 80, "TCP", None) is False

    plain = parse_policy(policy(ingress=[rule(ports=[port(80)])]))["rules"]["ingress"]
    assert match_http(plain[0], 80, "TCP", None) is True


def test_deny_precedence_and_default_deny():
    doc = policy(
        ingress=[
            rule(peers=[peer({"app": "frontend"})], ports=[port(80)], deny=True),
            rule(peers=[peer({"app": "frontend"})], ports=[port(80)]),
        ]
    )
    denied = run_flow(doc, ENDPOINTS, flow())
    assert denied["state"] == "denied" and denied["reason"] == "deny_rule"
    assert denied["rule"] == 0 and denied["stages"] == list(STAGES)

    open_policy = policy(ingress=[rule(peers=[peer({"app": "frontend"})], ports=[port(80)])])
    assert run_flow(open_policy, ENDPOINTS, flow())["state"] == "allowed"

    closed = run_flow(policy(ingress=[]), ENDPOINTS, flow())
    assert closed["state"] == "denied" and closed["reason"] == "default_deny"
    assert closed["rule"] == -1

    permissive = run_flow(policy(ingress=[], default_deny=False), ENDPOINTS, flow())
    assert permissive["state"] == "allowed" and permissive["reason"] == "default_allow"

    with pytest.raises(ValueError):
        run_flow(doc, ENDPOINTS, {"source": CLIENT})


def test_direction_and_end_to_end():
    egress = policy(
        endpoint_selector={"matchLabels": {"app": "batch"}},
        ingress=[rule(ports=[port(80)])],
        egress=[rule(peers=[peer({"app": "db"})], ports=[port(5432)], direction="egress")],
    )
    out = run_flow(egress, ENDPOINTS, flow(src=BATCH, dst=DB, port_number=5432))
    assert out["state"] == "allowed" and out["direction"] == "egress"

    wrong_port = run_flow(egress, ENDPOINTS, flow(src=BATCH, dst=DB, port_number=5433))
    assert wrong_port["state"] == "denied" and wrong_port["direction"] == "egress"

    inbound = run_flow(egress, ENDPOINTS, flow(src=CLIENT, dst=BATCH, port_number=5432))
    assert inbound["state"] == "denied" and inbound["direction"] == "ingress"

    skipped = run_flow(egress, ENDPOINTS, flow(src=CLIENT, dst=DB, port_number=5432))
    assert skipped["state"] == "skipped" and skipped["reason"] == "endpoint_not_listed"

    unselected = run_flow(
        policy(endpoint_selector={"matchLabels": {"app": "cache"}}), ENDPOINTS, flow()
    )
    assert unselected["state"] == "skipped" and unselected["stages"] == list(STAGES[:2])
