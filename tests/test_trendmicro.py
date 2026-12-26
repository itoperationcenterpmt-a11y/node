"""Trend Micro: reading answers, following pages safely, signing requests for Apex Central."""
import base64, hashlib, hmac, json
import pytest
from app import integrations, trendmicro as T

SRC = {"id": 1, "kind": "trend_v1", "url": "https://api.xdr.trendmicro.com", "verify_tls": True}


def test_endpoint_with_and_without_agent():
    a = T.v1_agent({"agentGuid": "g1", "endpointName": "PC-1", "lastUsedIp": "10.1.1.5", "os": {"name": "Windows 11"}, "isolationStatus": "off",
                    "eppAgent": {"status": "on", "protectionManager": "Apex One", "version": "14.0", "componentUpdateStatus": "upToDate", "lastConnectedDateTime": "2026-12-26T01:02:03Z"}})
    assert (a["protection"], a["os"], a["ip"], a["isolated"]) == ("on", "Windows 11", "10.1.1.5", False) and a["last_seen"].year == 2026
    assert T.v1_agent({"agentGuid": "g2", "endpointName": "PC-2", "eppAgent": {}})["protection"] == "none"


def test_alert_keeps_the_computers_and_knows_when_it_is_closed():
    raw = {"id": "WB-1", "model": "Ransomware", "severity": "HIGH", "status": "Open", "investigationStatus": "New", "createdDateTime": "2026-12-26T01:02:03Z",
           "impactScope": {"entities": [{"entityType": "host", "entityValue": {"name": "PC-1", "ips": ["10.1.1.5"]}}, {"entityType": "account", "entityValue": "bob"}]}}
    a = T.v1_alert(raw)
    assert a["severity"] == "high" and a["open"] and a["endpoints"] == [{"name": "PC-1", "ip": "10.1.1.5"}]
    assert not T.v1_alert({**raw, "status": "Closed"})["open"] and not T.v1_alert({**raw, "investigationStatus": "False Positive"})["open"]


def _server(monkeypatch, pages):
    asked = []

    def fake(method, url, body=None, verify=True, timeout=40, headers=None):
        asked.append((url, headers))
        return 200, json.dumps(pages[min(len(asked), len(pages)) - 1]).encode()
    monkeypatch.setattr(integrations, "_open", fake)
    return asked


def test_pages_are_followed_once_and_only_on_the_same_host(monkeypatch):
    nxt = "https://api.xdr.trendmicro.com/v3.0/x?skipToken=2"
    asked = _server(monkeypatch, [{"items": [1], "nextLink": nxt}, {"items": [2], "nextLink": nxt}])
    assert T.v1_pages(SRC, {"api_key": "k"}, "/v3.0/x", {"top": 100}) == [1, 2] and len(asked) == 2
    assert asked[0][1] == {"Authorization": "Bearer k"}
    asked = _server(monkeypatch, [{"items": [1], "nextLink": "https://evil.example/x"}])
    with pytest.raises(RuntimeError, match="another host"):
        T.v1_pages(SRC, {"api_key": "k"}, "/v3.0/x", {})
    assert len(asked) == 1  # the key never went there


def test_apex_token_is_signed_over_the_request():
    h, c, s = T.apex_token("app-1", "secret", "get", "/WebApp/API/AgentResource/ProductAgents").split(".")
    pad = lambda x: base64.urlsafe_b64decode(x + "=" * (-len(x) % 4))
    assert json.loads(pad(h)) == {"alg": "HS256", "typ": "JWT"}
    claims = json.loads(pad(c))
    assert claims["appid"] == "app-1" and claims["version"] == "V1"
    assert claims["checksum"] == base64.b64encode(hashlib.sha256(b"GET|/webapp/api/agentresource/productagents||").digest()).decode()
    assert pad(s) == hmac.new(b"secret", f"{h}.{c}".encode(), hashlib.sha256).digest()


@pytest.mark.parametrize("status,body,text", [(401, b"", "refused the key"), (429, b"", "slow down"), (302, b"", "redirect"), (500, b"<b>x</b>", "HTTP 500"), (200, b"<html>", "JSON")])
def test_errors_say_what_to_do(monkeypatch, status, body, text):
    monkeypatch.setattr(integrations, "_open", lambda *a, **k: (status, body))
    with pytest.raises(RuntimeError, match=text):
        T._get(SRC, "https://api.xdr.trendmicro.com/x", {})


def test_the_test_button_names_the_missing_permission(monkeypatch):
    def get(src, path, headers, timeout=40):
        if "workbench" in path:
            raise RuntimeError("refused")
        return {"items": [1, 2]}
    monkeypatch.setattr(T, "_get", get)
    with pytest.raises(RuntimeError, match="alerts of the last 7 days: refused .readable: 2 endpoints"):
        T.test(SRC, {"api_key": "k"})
    monkeypatch.setattr(T, "_get", lambda *a, **k: {"items": [1], "nextLink": "x"})
    assert T.test(SRC, {"api_key": "k"}) == "Connected to Vision One, readable: 1+ endpoints, 1+ alerts of the last 7 days"
