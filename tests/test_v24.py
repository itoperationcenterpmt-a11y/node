import pytest
from app import integrations, ipam, people, sites, topology


def test_pan_get_retries_a_busy_device_then_names_the_answer(monkeypatch):
    calls = []

    def fake(method, url, **k):
        calls.append(url)
        return 200, b"<!DOCTYPE html><html><body>Please wait<br></body></html>" if len(calls) < 3 else b"<response status='success'><result/></response>"
    monkeypatch.setattr(integrations, "_open", fake)
    monkeypatch.setattr(integrations.time, "sleep", lambda s: None)
    src = {"url": "https://x", "verify_tls": False}
    assert integrations.pan_get(src, {}, type="op").get("status") == "success" and len(calls) == 3
    calls.clear()
    monkeypatch.setattr(integrations, "_open", lambda *a, **k: (200, b"<!DOCTYPE html><html><body>Login page<br></body></html>"))
    with pytest.raises(RuntimeError, match="Login page"):
        integrations.pan_get(src, {}, type="op")


def test_pan_get_survives_characters_xml_forbids(monkeypatch):
    body = "<response status='success'><result><entry><misc>a\x1b￿b</misc></entry></result></response>".encode("utf-8")
    monkeypatch.setattr(integrations, "_open", lambda *a, **k: (200, body))
    root = integrations.pan_get({"url": "https://x", "verify_tls": False}, {}, type="log")
    assert root.findtext(".//misc") == "ab"


def test_site_limited_roles_are_pinned_to_their_site():
    own, free = {"scope": "own", "site": "Badas"}, {"scope": "all", "site": ""}
    assert ipam.mine(own) == "Badas" and ipam.mine(free) == ""
    assert ipam.mine({"scope": "own", "site": ""}) == "-none-"  # an account without a site sees nothing
    assert people._mine(own, "Badas") and not people._mine(own, "Dumai") and not people._mine(own, "") and people._mine(free, "Dumai")


def test_topology_normalize_link_orders_endpoints_and_validates():
    assert topology.normalize_link(5, 2, "Gi0/1", "eth1/2", "MGMT", "  MGMT  ") == (2, 5, "eth1/2", "Gi0/1", "mgmt", "MGMT")
    assert topology.normalize_link(1, 3, "p1", "p2", "invalid_type", "Core") == (1, 3, "p1", "p2", "data", "Core")
    with pytest.raises(ValueError):
        topology.normalize_link(4, 4, "p1", "p2")


def test_sites_normalize_site_link_orders_and_validates():
    assert sites.normalize_site_link("Head Office", "Branch Belawan", "SDWAN", "  MPLS  ", "100M", "Main") == (
        "Branch Belawan", "Head Office", "sdwan", "MPLS", "100M", "Main"
    )
    assert sites.normalize_site_link("A", "B", "unknown", "", "", "") == ("A", "B", "sdwan", "", "", "")
    with pytest.raises(ValueError):
        sites.normalize_site_link("Head Office", "Head Office")
