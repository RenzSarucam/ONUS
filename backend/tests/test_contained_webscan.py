import hashlib
import json
import pytest

DOMAIN = "fixture.example"
ORIGIN = "http://127.0.0.1:8080"


def observation(path="/", csp=False):
    return {"path": path, "status": 200, "length": 2, "sha256": hashlib.sha256(b"ok").hexdigest(),
            "headers": {"content-security-policy": "present"} if csp else {}, "truncated": False}


def test_zap_csp_claim_requires_actual_observed_absence():
    from analysis.contained_webscan import parse_web_output
    raw = json.dumps({"site": [{"@name": ORIGIN, "alerts": [{"pluginid": "10038", "instances": [{"uri": ORIGIN+"/", "method": "GET"}]}]}]}).encode()
    findings = parse_web_output("zap", raw, DOMAIN, ORIGIN, [observation()])
    assert len(findings) == 1 and findings[0]["type"] == "missing_csp"
    assert findings[0]["target"] == DOMAIN and findings[0]["module"] == "webscan"
    assert parse_web_output("zap", raw, DOMAIN, ORIGIN, [observation(csp=True)]) == []


def test_zap_baseline_root_uri_without_trailing_slash_is_corroborated():
    from analysis.contained_webscan import parse_web_output
    raw = json.dumps({"site": [{"@name": ORIGIN, "alerts": [{"pluginid": "10038", "instances": [{"uri": ORIGIN, "method": "GET"}]}]}]}).encode()
    result = parse_web_output("zap", raw, DOMAIN, ORIGIN, [observation()])
    assert len(result) == 1 and result[0]['details']['path'] == '/'


def test_nikto_messages_do_not_supply_severity_or_sensitive_evidence():
    from analysis.contained_webscan import parse_web_output
    raw = json.dumps([{"host": "127.0.0.1", "port": "8080", "vulnerabilities": [{
        "url": "/", "method": "GET", "msg": "Content-Security-Policy: secret-marker", "severity": "Critical"}]}]).encode()
    result = parse_web_output("nikto", raw, DOMAIN, ORIGIN, [observation()])
    assert result[0]["severity"] == "Medium"
    assert "secret-marker" not in json.dumps(result)


def test_katana_discovered_external_links_are_not_findings():
    from analysis.contained_webscan import parse_web_output
    records = [{"request": {"endpoint": ORIGIN+"/login"}}, {"request": {"endpoint": "https://outside.invalid/"}}]
    raw = b"\n".join(json.dumps(r).encode() for r in records)
    result = parse_web_output("katana", raw, DOMAIN, ORIGIN, [observation("/login")])
    assert len(result) == 1 and result[0]["severity"] == "Informational"
    assert result[0]["target"] == DOMAIN


def test_web_output_is_bounded_and_unknown_tool_rejected():
    from analysis.contained_webscan import parse_web_output
    with pytest.raises(ValueError):
        parse_web_output("bash", b"{}", DOMAIN, ORIGIN, [])
    with pytest.raises(ValueError):
        parse_web_output("zap", b"x"*(1024*1024+1), DOMAIN, ORIGIN, [])


def test_contained_parser_accepts_canonical_ipv6_target_label():
    from analysis.contained_tool_parsers import parse_nuclei
    assert parse_nuclei(b'', '2001:4860:4860::8888', ORIGIN, []) == []


@pytest.mark.parametrize('tool', ['zap', 'nikto', 'katana'])
def test_changing_login_bodies_do_not_invalidate_matching_header_or_path_evidence(tool):
    from analysis.contained_webscan import parse_web_output
    first = observation(csp=True)
    second = {**first, 'length':5, 'sha256':hashlib.sha256(b'nonce').hexdigest()}
    if tool == 'zap':
        raw = json.dumps({'site':[{'@name':ORIGIN,'alerts':[]}]}).encode()
    elif tool == 'nikto':
        raw = json.dumps([{'host':'127.0.0.1','port':8080,'vulnerabilities':[]}]).encode()
    else:
        raw = json.dumps({'request':{'endpoint':ORIGIN+'/'}}).encode()
    result = parse_web_output(tool, raw, DOMAIN, ORIGIN, [first, second])
    assert len(result) == (1 if tool == 'katana' else 0)
    if tool == 'katana':
        assert '2' in result[0]['evidence'] and '5' in result[0]['evidence']
        assert 'varies' in result[0]['evidence']


@pytest.mark.parametrize('change', [{'status':500}, {'headers':{}}])
def test_changing_security_header_or_status_is_not_accepted_as_agreeing_evidence(change):
    from analysis.contained_webscan import parse_web_output
    first = observation(csp=True)
    with pytest.raises(ValueError):
        parse_web_output('nikto', json.dumps([{'host':'127.0.0.1','port':8080,'vulnerabilities':[]}]).encode(),
                         DOMAIN, ORIGIN, [first, {**first, **change}])
