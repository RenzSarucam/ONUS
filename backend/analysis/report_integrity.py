"""Evidence applicability and factual report summaries; no network or database."""
import ipaddress
from urllib.parse import urlsplit

OBSERVATION_TYPES = frozenset({
    'hsts_not_applicable', 'cookie_javascript_access', 'cookie_httponly_review',
    'cookie_transport_review', 'cookie_samesite_review', 'crawl_coverage_observation',
    'js_hidden_endpoints', 'nikto_header_observation', 'endpoint_not_found',
    'endpoint_unconfirmed', 'http_service_observed', 'no_waf_detected',
})


INVENTORY_TYPES = frozenset({
    'tech_detected', 'waf_detected', 'waf_unknown', 'no_waf_detected',
    'subdomain_found', 'live_subdomain', 'open_port', 'open_port_naabu',
    'scan_timeout', 'whois_registrar', 'whois_creation_date', 'whois_nameservers',
    'whois_abuse_contact', 'dns_a_record', 'dns_mx_record', 'dns_txt_record',
    'dns_ns_record', 'dns_cname_record', 'headers_present_summary',
    'testssl_scanTime', 'testssl_capability', 'exposed_path_401', 'exposed_path_403',
    'exposed_path_301', 'exposed_path_302', 'exposed_admin_panel_denied',
    'crawled_endpoint_katana', 'auth_login_confirmed',
})


def hsts_applicable(url):
    parsed = urlsplit(url)
    if parsed.scheme.lower() != 'https' or not parsed.hostname:
        return False
    try:
        ipaddress.ip_address(parsed.hostname)
    except ValueError:
        return True
    return False


def response_identity(finding):
    context = (finding.get('details') or {}).get('response_context') or {}
    return (context.get('method'), context.get('url'), context.get('http_status'))


def prompt_response_context(finding):
    from reports.sanitization import sanitize_report
    context = (finding.get('details') or {}).get('response_context') or {}
    if not context:
        return {}
    return sanitize_report({
        'url': str(context.get('url') or '')[:1024],
        'method': str(context.get('method') or '')[:16],
        'http_status': context.get('http_status'),
        'headers': {key: str(value)[:1024] for key, value in
                    (context.get('headers') or {}).items() if key.lower() in
                    {'content-security-policy', 'strict-transport-security',
                     'x-content-type-options', 'referrer-policy', 'permissions-policy'}},
    })


def coverage_limited(modules):
    if not modules:
        return True
    expected = {'owasp', 'recon', 'nuclei', 'headers', 'ssl_tls', 'webscan',
                'enumeration', 'tech_fingerprint'}
    if not expected.issubset({module.get('module') for module in modules}):
        return True
    for module in modules:
        applicable_skip = (module.get('module') == 'ssl_tls'
            and module.get('status') == 'skipped'
            and module.get('error') == 'TLS not applicable to an HTTP target')
        if not applicable_skip and module.get('status') != 'success':
            return True
        if module.get('not_assessed'):
            return True
        if any(state != 'success' for state in (module.get('tool_statuses') or {}).values()):
            return True
    return False


def factual_summary(findings, domain, modules):
    security = [f for f in findings if f.get('severity') not in ('Informational', 'Info')]
    confirmed = sum(f.get('confidence') == 'confirmed' for f in security)
    limited = coverage_limited(modules)
    parts = [f'Assessment of {domain} recorded {len(security)} security finding(s) '
             f'and {len(findings)-len(security)} informational or context observation(s).',
             f'{confirmed} security finding(s) have confirmed evidence; the remaining '
             'findings require verification before remediation decisions.']
    if limited:
        parts.append('Assessment coverage is limited or incomplete; the recorded '
                     'findings score does not establish the overall security of the application.')
    else:
        parts.append('The score describes recorded findings within the assessed scope; '
                     'it is not proof that the application is secure.')
    if any(f.get('module') in ('headers', 'webscan') for f in findings):
        parts.append('Header and crawler observations apply to their individual response '
                     'URLs and statuses; compare that context before changing configuration.')
    return ' '.join(parts)


def observation_guidance(finding):
    kind = finding.get('type')
    if kind == 'cookie_missing_secure':
        return ('A potentially security-related cookie was observed without Secure. Its purpose and the intended HTTPS deployment must be verified; interception has not been demonstrated.',
                'Identify the cookie purpose and intended HTTPS endpoint. For authentication or CSRF state, deploy HTTPS and enable Secure in the appropriate cookie configuration, then test login and token flows. Setting Secure on an HTTP-only deployment is not a standalone fix.')
    if kind == 'cookie_missing_httponly':
        return ('A cookie whose name resembles session or authentication state was observed without HttpOnly. This is a review signal, not proof that XSS exists or that the cookie contains credentials.',
                'Confirm the cookie carries authentication state and is not intentionally JavaScript-readable. Protect actual session cookies with HttpOnly; review JavaScript-readable CSRF tokens separately before changing their attributes.')
    if kind == 'cookie_missing_samesite':
        return ('An explicit SameSite attribute was missing or unsuitable on a potentially security-related cookie. Browser defaults and the application CSRF defenses affect the impact; a CSRF exploit has not been demonstrated.',
                'Check the cookie purpose and supported browser behavior. Choose an explicit Lax, Strict, or None with Secure policy compatible with the legitimate login/cross-site flow, and verify server-side CSRF token validation.')
    if kind == 'hsts_not_applicable':
        return ('HSTS policy assessment does not apply to this HTTP or IP-literal response.',
                'Review the intended HTTPS DNS hostname separately. Do not add HSTS to an HTTP IP response as a fix.')
    if kind == 'cookie_javascript_access':
        return ('This cookie name resembles a CSRF token. Such cookies may intentionally be readable by JavaScript; its purpose has not been verified.',
                'Check how the application reads this CSRF cookie. Do not add HttpOnly blindly; verify the CSRF header/token flow and protect actual session cookies separately.')
    if kind in ('cookie_httponly_review', 'cookie_transport_review', 'cookie_samesite_review'):
        return ('A cookie attribute was observed, but the cookie purpose and security impact have not been established.',
                'Identify whether the cookie carries authentication, CSRF state, preferences or other data. Review HTTPS transport and the required JavaScript/cross-site behavior before changing its flags.')
    if kind in ('js_hidden_endpoints', 'crawl_coverage_observation'):
        return ('Crawler coverage cannot be inferred from the presence or absence of ZAP vulnerability alerts. These are assessment observations, not proof of an application weakness.',
                'Review the actual crawler inventories and completed scan coverage. Seed authorized URLs into a subsequent assessment if needed; no application code change is justified by this observation alone.')
    if kind == 'nikto_header_observation':
        return ('Nikto reported a header observation for a particular path. The original response headers and status were not retained, so this does not establish site-wide header absence.',
                'Inspect the exact URL, redirects, HTTP status and raw response headers. Compare them with the header module observations before deciding whether configuration needs to change.')
    if kind == 'endpoint_not_found':
        return ('The crawler attempted this URL and recorded HTTP 404. A linked or attempted URL is not proof that an endpoint exists.',
                'Review the link only if it is unexpected. This entry alone does not justify a vulnerability fix.')
    if kind == 'endpoint_unconfirmed':
        return ('The crawler recorded a candidate URL without a usable response status; reachability has not been established.',
                'Verify the candidate URL within the authorized scope before treating it as an existing endpoint or a vulnerability.')
    if kind == 'http_service_observed':
        return ('An HTTP service responded to the probe. Its status may indicate access denial or an error; this is inventory rather than proof of a vulnerability.',
                'Review the exact response and intended access policy. HTTP 403 does not identify a firewall or prove that application functionality was assessed.')
    if kind == 'no_waf_detected':
        return ('The fingerprinting tool did not identify a WAF. This does not establish that no firewall, WAF or filtering rules exist.',
                'Review the authorized network configuration and access logs if filtering is suspected. Nondetection alone does not justify changing application code or adding a WAF.')
    if kind == 'crawled_endpoint_katana':
        return ('Katana recorded an HTTP response for this candidate URL. The status and URL describe an inventory observation, not a demonstrated vulnerability.',
                'Review the exact URL and response status before treating this entry as an application route requiring security remediation.')
    if kind == 'headers_present_summary':
        return ('These header values were observed on one recorded response. Presence alone does not establish that every value is secure or that other routes return the same headers.',
                'Compare the exact response URL/status and full policy with other header observations before deciding whether configuration changes are needed.')
    return None
