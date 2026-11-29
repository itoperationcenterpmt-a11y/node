"""2.3: what is typed in the terminal is audited line by line, Panorama log lines, AP to site mapping, site keys."""
from app import integrations, sites, ssh


def test_recorder_lines_and_hidden_passwords():
    r = ssh.Recorder()
    r.out("SW-01#")
    assert r.key("show versx\x7fion\r") == ["show version"]
    r.out("Password: ")
    assert r.key("secret123\r") == []  # the device does not echo it, so it must not reach the audit log
    r.out("SW-01#")
    assert r.key("a\rb\r") == ["a", "b"]  # a pasted block gives one line per Enter
    assert r.key("abc\x03\r") == []  # Ctrl-C drops the line
    r.out("\r\nSW-01#show interf")
    assert r.key("\x1b[A\r") == ["SW-01#show interf"]  # history keys: the line is read back from the device echo


def test_panorama_messages():
    sev, app, msg = integrations.pan_message("config", {"admin": "bob", "cmd": "edit", "path": "/config/shared", "result": "Succeeded"})
    assert app == "panorama-config" and "bob" in msg and "Succeeded" in msg
    sev, app, msg = integrations.pan_message("threat", {"severity": "high", "src": "1.1.1.1", "dst": "2.2.2.2", "threatid": "x"})
    assert sev == 3 and "1.1.1.1 -> 2.2.2.2" in msg


def test_ap_site_from_name_then_zone():
    codes, names = {"srg": "Tj Emas"}, {"tjemas": "Tj Emas", "makassar": "Makassar"}
    assert integrations.site_of_ap("SRG-RUANG IT", "x", codes, names) == "Tj Emas"
    assert integrations.site_of_ap("zzz-1", "Makassar", codes, names) == "Makassar"
    assert integrations.site_of_ap("zzz-1", "", codes, names) == ""


def test_site_key_ignores_prefix_and_spacing():
    assert sites._key("Branch Pare Pare") == sites._key("Parepare") == "parepare"
    assert sites._key("Kawasan Kuala Langsa") == sites._key("Kuala Langsa")
