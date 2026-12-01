import pytest


def test_preserves_explicit_url_scope():
    from scan_target import parse_scan_target
    target = parse_scan_target('http://192.168.1.20:8080/App/?a=1')
    assert (target.url, target.host, target.scheme, target.port, target.path) == (
        'http://192.168.1.20:8080/App/?a=1', '192.168.1.20', 'http', 8080, '/App/')
    assert parse_scan_target('Example.COM').url == 'https://example.com/'
    assert parse_scan_target('https://EXAMPLE.com:443/').url == 'https://example.com:443/'


@pytest.mark.parametrize('value', [
    'https://user@example.com', 'file:///etc/passwd', 'https://example.com:99999/',
    'https://example.com/#fragment', 'https://example.com/a/../b', 'http://example.com:0/', 'http://example.com:0000/',
    'https://example.com/a/%252e%252e/b', 'https://example.com/a%2fb',
    'https://example.com/a\\b', 'https://example.com/%ZZ', 'https://example.com/\nfoo',
])
def test_rejects_ambiguous_target(value):
    from scan_target import parse_scan_target
    with pytest.raises(ValueError):
        parse_scan_target(value)


def test_redirect_scope_cannot_expand_target():
    from scan_target import parse_scan_target, target_allows_url
    target = parse_scan_target('http://example.com:8080/App')
    assert target_allows_url(target, 'http://example.com:8080/App/child')
    for url in ['http://example.com:8080/Application', 'http://example.com/App',
                'https://example.com:8080/App', 'http://other.example:8080/App',
                'http://example.com:8080/App/%2e%2e/admin']:
        assert not target_allows_url(target, url)
    assert not target_allows_url(parse_scan_target('https://example.com/?q=1'), 'https://example.com/?q=2')


def test_full_scope_allows_same_origin_sibling_paths_but_not_another_port():
    from scan_target import parse_scan_target, target_allows_url
    target = parse_scan_target('http://10.10.99.81:99/rop/login')
    assert target_allows_url(target, 'http://10.10.99.81:99/admin', mode='full')
    assert not target_allows_url(target, 'http://10.10.99.81:100/admin', mode='full')
    assert not target_allows_url(target, 'http://10.10.99.82:99/admin', mode='full')
    assert not target_allows_url(target, 'http://10.10.99.81:99/admin', mode='quick')


@pytest.mark.parametrize('url,canonical', [
    ('https://example.com/A B', 'https://example.com/A%20B'),
    ('https://example.com/café', 'https://example.com/caf%C3%A9'),
    ('https://example.com/%7Euser?q=%61', 'https://example.com/~user?q=a'),
])
def test_confirmation_uses_the_same_wire_url_as_the_http_client(url, canonical):
    from scan_target import parse_scan_target, target_allows_url
    from requests import Request
    target = parse_scan_target(url)
    assert target.url == canonical
    assert target_allows_url(target, Request('GET', url).prepare().url)
