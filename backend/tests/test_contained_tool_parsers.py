"""Offline contracts for converting contained tool output into bounded findings."""
import json

import pytest

from analysis.contained_tool_parsers import parse_ffuf, parse_nuclei


ORIGIN = "http://egress-proxy:8080"
DOMAIN = "fixture.example"
BASELINE = "/onus-missing-baseline"


def observation(path="/", **changes):
    value = {"path": path, "status": 200, "length": 12, "sha256": "a" * 64,
             "headers": {"content-type": "text/html"}}
    value.update(changes)
    return value


def nuclei(**changes):
    value = {"template-id": "onus-header-csp", "matched-at": ORIGIN + "/"}
    value.update(changes)
    return json.dumps(value).encode()


def ffuf(path="/admin", **changes):
    result = {"url": ORIGIN + path, "status": 200, "length": 12}
    result.update(changes)
    return json.dumps({"results": [result]}).encode()


def responses(**changes):
    return [observation(BASELINE, status=404), observation("/admin", **changes)]


def test_nuclei_emits_only_fixed_missing_csp_finding():
    result = parse_nuclei(nuclei(info={"severity": "critical", "name": "SECRET",
                                      "classification": {"cve-id": "CVE-SECRET"}},
                                 response="TOKEN_SECRET"), DOMAIN, ORIGIN, [observation()])
    assert result == [{"module": "nuclei", "tool": "nuclei", "type": "missing_csp",
                       "title": "Missing Content-Security-Policy header", "target": DOMAIN,
                       "evidence": "No CSP set - XSS mitigation policy absent", "severity": "Medium",
                       "confidence": "unverified", "found_by": ["nuclei"]}]


@pytest.mark.parametrize("changes", [
    {"status": 404}, {"truncated": True},
    {"headers": {"content-security-policy": "default-src 'self'"}},
    {"headers": {"content-security-policy": ""}},
])
def test_nuclei_requires_complete_successful_observation_without_csp(changes):
    assert parse_nuclei(nuclei(), DOMAIN, ORIGIN, [observation(**changes)]) == []


@pytest.mark.parametrize("changes", [
    {"template-id": "CVE-2026-SECRET"}, {"template-id": []},
    {"matched-at": "http://evil.example/"}, {"matched-at": ORIGIN + "/unknown"},
    {"matched-at": ORIGIN + "/?token=SECRET"}, {"matched-at": ORIGIN + "/#SECRET"},
    {"matched-at": "http://user:SECRET@egress-proxy:8080/"},
    {"matched-at": ORIGIN + "/%2e%2e/admin"}, {"matched-at": None},
])
def test_nuclei_rejects_unknown_template_and_scope(changes):
    with pytest.raises(ValueError):
        parse_nuclei(nuclei(**changes), DOMAIN, ORIGIN, [observation()])


def test_nuclei_deduplicates_fixed_header_finding():
    assert len(parse_nuclei(nuclei() + b"\n" + nuclei(), DOMAIN, ORIGIN, [observation()])) == 1


def test_ffuf_records_distinct_response_as_informational_without_tool_secrets():
    result = parse_ffuf(ffuf(input={"FUZZ": "SECRET"}, contenttype="SECRET",
                            redirectlocation="https://SECRET", severity="Critical"),
                        DOMAIN, ORIGIN, responses(), ["/admin"], BASELINE)
    assert result == [{"module": "ffuf", "tool": "ffuf", "type": "endpoint_response",
                       "title": "Observed distinct response", "target": DOMAIN,
                       "evidence": "Path: /admin; status: 200; type: text/html; length: 12",
                       "severity": "Informational", "confidence": "unverified",
                       "found_by": ["ffuf"]}]


def test_ffuf_suppresses_identical_spa_catch_all():
    assert parse_ffuf(ffuf(), DOMAIN, ORIGIN,
                      [observation(BASELINE), observation("/admin")], ["/admin"], BASELINE) == []


@pytest.mark.parametrize("changes", [
    {"status": 401}, {"length": 13}, {"sha256": "b" * 64},
    {"headers": {"content-type": "application/json"}},
])
def test_ffuf_retains_response_when_any_baseline_fingerprint_component_differs(changes):
    observed = observation("/admin", **changes)
    raw = ffuf(status=observed["status"], length=observed["length"])
    assert len(parse_ffuf(raw, DOMAIN, ORIGIN, [observation(BASELINE), observed],
                          ["/admin"], BASELINE)) == 1


@pytest.mark.parametrize("changes", [
    {"url": "http://evil.example/admin"}, {"url": ORIGIN + "/private"},
    {"url": ORIGIN + "/admin?token=SECRET"}, {"status": 201}, {"length": 11},
    {"status": True}, {"length": "12"}, {"url": []},
])
def test_ffuf_rejects_unauthorized_or_uncorroborated_results(changes):
    with pytest.raises(ValueError):
        parse_ffuf(ffuf(**changes), DOMAIN, ORIGIN, responses(), ["/admin"], BASELINE)


def test_ffuf_requires_complete_baseline_and_candidate():
    for observations in ([observation("/admin")],
                         [observation(BASELINE, truncated=True), observation("/admin")]):
        with pytest.raises(ValueError):
            parse_ffuf(ffuf(), DOMAIN, ORIGIN, observations, ["/admin"], BASELINE)
    assert parse_ffuf(ffuf(), DOMAIN, ORIGIN, responses(truncated=True),
                      ["/admin"], BASELINE) == []


def test_ffuf_never_copies_arbitrary_header_values():
    result = parse_ffuf(ffuf(), DOMAIN, ORIGIN,
                        responses(headers={"content-type": "SECRET/SECRET; token=SECRET",
                                           "set-cookie": "token=SECRET"}), ["/admin"], BASELINE)
    assert "SECRET" not in json.dumps(result)
    assert "type: unknown" in result[0]["evidence"]


@pytest.mark.parametrize("raw", [b"[]", b"null", b"true", b'"SECRET"', b"{", b"\xff",
                                  b" " * (1024 * 1024 + 1), b'{"results":null}',
                                  b'{"results":[null]}', b'{"results":[],"results":[]}',
                                  b'{"results":[],"extra":NaN}'])
def test_ffuf_rejects_malformed_oversized_or_wrong_types(raw):
    with pytest.raises(ValueError):
        parse_ffuf(raw, DOMAIN, ORIGIN, responses(), ["/admin"], BASELINE)


@pytest.mark.parametrize("raw", [b"[]", b"null", b"true", b"{", b"\xff",
                                  b" " * (1024 * 1024 + 1), b"\n".join([nuclei()] * 101),
                                  b'{"template-id":"onus-header-csp","matched-at":NaN}',
                                  b'{"template-id":"onus-header-csp","template-id":"bad"}'])
def test_nuclei_rejects_malformed_oversized_or_wrong_types(raw):
    with pytest.raises(ValueError):
        parse_nuclei(raw, DOMAIN, ORIGIN, [observation()])


def test_ffuf_rejects_more_than_100_records():
    raw = json.dumps({"results": [json.loads(ffuf())["results"][0]] * 101}).encode()
    with pytest.raises(ValueError):
        parse_ffuf(raw, DOMAIN, ORIGIN, responses(), ["/admin"], BASELINE)


@pytest.mark.parametrize("changes", [
    {"status": True}, {"length": -1}, {"sha256": "bad"}, {"headers": []},
    {"headers": {"Content-Type": "text/html"}}, {"headers": {"x": ["bad"]}},
    {"headers": {"x": "x" * 4097}}, {"truncated": "false"}, {"path": "//evil"},
])
def test_observations_are_strict_and_bounded(changes):
    with pytest.raises(ValueError):
        parse_nuclei(nuclei(), DOMAIN, ORIGIN, [observation(**changes)])


def test_parser_rejects_entire_batch_if_later_record_is_out_of_scope():
    with pytest.raises(ValueError):
        parse_nuclei(nuclei() + b"\n" + nuclei(**{"matched-at": "http://evil.example/"}),
                      DOMAIN, ORIGIN, [observation()])


def test_ffuf_rejects_entire_batch_if_later_record_is_out_of_scope():
    records = [json.loads(ffuf())["results"][0],
               {"url": "http://evil.example/admin", "status": 200, "length": 12}]
    with pytest.raises(ValueError):
        parse_ffuf(json.dumps({"results": records}).encode(), DOMAIN, ORIGIN,
                   responses(), ["/admin"], BASELINE)


def test_empty_valid_tool_output_is_not_a_finding():
    assert parse_nuclei(b"", DOMAIN, ORIGIN, []) == []
    assert parse_ffuf(b'{"results":[]}', DOMAIN, ORIGIN, responses(),
                      ["/admin"], BASELINE) == []


def test_100_records_are_accepted_and_duplicate_ffuf_paths_do_not_flood_findings():
    record = json.loads(ffuf())["results"][0]
    raw = json.dumps({"results": [record] * 100}).encode()
    assert len(parse_ffuf(raw, DOMAIN, ORIGIN, responses(), ["/admin"], BASELINE)) == 1
    assert len(parse_nuclei(b"\n".join([nuclei()] * 100), DOMAIN, ORIGIN,
                            [observation()])) == 1


@pytest.mark.parametrize("origin", ["https://egress-proxy:8080", ORIGIN + "/",
                                     ORIGIN + "?token=SECRET", ORIGIN + "#fragment",
                                     "http://user:SECRET@egress-proxy:8080",
                                     "http://egress-proxy:99999", None])
def test_proxy_origin_must_be_an_exact_http_origin(origin):
    with pytest.raises(ValueError):
        parse_nuclei(nuclei(), DOMAIN, origin, [observation()])


def test_conflicting_observations_are_not_arbitrarily_selected():
    with pytest.raises(ValueError):
        parse_nuclei(nuclei(), DOMAIN, ORIGIN,
                      [observation(), observation(headers={"content-security-policy": "SECRET"})])


def test_identical_observations_can_correspond_to_repeated_tool_requests():
    assert len(parse_nuclei(nuclei(), DOMAIN, ORIGIN, [observation(), observation()])) == 1


@pytest.mark.parametrize('csp', [False, True])
def test_csp_check_accepts_changing_bodies_only_when_header_evidence_agrees(csp):
    headers = {'content-type':'text/html', **({'content-security-policy':'present'} if csp else {})}
    observations = [observation(headers=headers), observation(headers=headers, sha256='b'*64, length=19)]
    result = parse_nuclei(nuclei(), DOMAIN, ORIGIN, observations)
    assert len(result) == (0 if csp else 1)


def test_ffuf_still_refuses_ambiguous_body_fingerprints():
    with pytest.raises(ValueError):
        parse_ffuf(ffuf(), DOMAIN, ORIGIN,
                   responses()+[observation('/admin',sha256='b'*64)], ['/admin'], BASELINE)


def test_excessively_nested_json_is_rejected_without_recursion_error():
    with pytest.raises(ValueError):
        parse_ffuf(b'{"results":' + b"[" * 2000 + b"]" * 2000 + b"}", DOMAIN,
                   ORIGIN, responses(), ["/admin"], BASELINE)


def test_errors_do_not_republish_tool_secrets():
    with pytest.raises(ValueError) as error:
        parse_nuclei(nuclei(**{"matched-at": "http://SECRET.invalid/"}),
                      DOMAIN, ORIGIN, [observation()])
    assert "SECRET" not in str(error.value)
