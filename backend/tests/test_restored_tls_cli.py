"""Compatibility with the retained testssl.sh 3.2.5 executable."""
from pathlib import Path


def test_testssl_uses_supported_connect_timeout(monkeypatch, tmp_path):
    from restored_scanners import ssl_tls
    commands = []

    class CompletedProcess:
        returncode = 0

        def __init__(self, argv, **kwargs):
            commands.append(argv)

        def communicate(self, timeout=None):
            return b'', b''

        def poll(self):
            return 0

    monkeypatch.setattr(ssl_tls.shutil, 'which', lambda name: '/usr/local/bin/' + name)
    monkeypatch.setattr(ssl_tls, 'output_path', lambda name: str(tmp_path / name))
    monkeypatch.setattr(ssl_tls, '_tls_tool_target', lambda domain: 'example.com:8443')
    monkeypatch.setattr(ssl_tls.subprocess, 'Popen', CompletedProcess)
    ssl_tls._run_testssl('fixture', 'example.com')
    assert '--connect-timeout' in commands[0]
    assert '--socket-timeout' not in commands[0]
    assert commands[0][-1] == 'example.com:8443'
