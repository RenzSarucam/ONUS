import hashlib
import json
from pathlib import Path
import ssl
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from analysis.offline_capture import analyze_tls_session


@unittest.skipUnless(shutil.which("openssl"), "test certificate generation requires OpenSSL CLI")
class MemoryTLSTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        root = Path(temp.name)
        cert, key = root / "cert.pem", root / "key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=fixture.example", "-addext", "subjectAltName=DNS:fixture.example",
                        "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True, timeout=15)
        cls.der_hash = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
        cls.client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        cls.client.load_verify_locations(cafile=str(cert))
        cls.server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        cls.server.load_cert_chain(str(cert), str(key))
        cls.registry = root / "registry.json"
        cls.registry.write_text(json.dumps({"targets": [{"host": "fixture.example", "modes": ["quick"]}]}))

    def handshake(self, host="fixture.example", context=None):
        incoming, outgoing, to_server, from_server = (ssl.MemoryBIO() for _ in range(4))
        client = (context or self.client).wrap_bio(incoming, outgoing, server_hostname=host)
        server = self.server.wrap_bio(to_server, from_server, server_side=True)
        ready = set()
        for _ in range(12):
            for side, output, peer in ((client, outgoing, to_server), (server, from_server, incoming)):
                if side not in ready:
                    try:
                        side.do_handshake()
                        ready.add(side)
                    except ssl.SSLWantReadError:
                        pass
                if output.pending:
                    peer.write(output.read())
            if len(ready) == 2:
                return client
        self.fail("Fixture handshake did not finish within the iteration budget")

    def setUp(self):
        for name in ("socket.socket", "socket.getaddrinfo", "subprocess.Popen"):
            self.enterContext(patch(name, side_effect=AssertionError("Unexpected I/O during TLS analysis")))

    def test_negotiated_session_certificate_identity_and_cipher(self):
        session = self.handshake()
        result = analyze_tls_session(session, "fixture.example", self.registry)
        self.assertEqual(result["certificate_sha256"], self.der_hash)
        self.assertEqual(result["cipher"], session.cipher()[0])
        self.assertEqual(result["observation"]["tls"]["protocol"], session.version())
        self.assertEqual(result["module_results"][0]["findings"], [])

    def test_full_only_approval_accepts_full_session_analysis(self):
        registry = self.registry.with_name("full-only.json")
        registry.write_text(json.dumps({"targets": [{"host": "fixture.example", "modes": ["full"]}]}))
        result = analyze_tls_session(self.handshake(), "fixture.example", registry, mode="full")
        self.assertEqual(result["certificate_sha256"], self.der_hash)
        with self.assertRaises(PermissionError):
            analyze_tls_session(self.handshake(), "fixture.example", registry)

    def test_untrusted_peer_rejected(self):
        with self.assertRaises(ssl.SSLCertVerificationError):
            self.handshake(context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT))

    def test_wrong_hostname_rejected(self):
        with self.assertRaises(ssl.SSLCertVerificationError):
            self.handshake("other.example")

    def test_cannot_relabel_session_as_another_host(self):
        with self.assertRaises(PermissionError):
            analyze_tls_session(self.handshake(), "other.example", self.registry)

    def test_missing_registry_denies_verified_session(self):
        with self.assertRaises(PermissionError):
            analyze_tls_session(self.handshake(), "fixture.example", self.registry.with_name("absent.json"))

    def test_current_context_flags_cannot_relabel_wrong_certificate(self):
        host = "other.example"
        checked = self.handshake()
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_verify_locations(cadata=ssl.DER_cert_to_PEM_cert(checked.getpeercert(binary_form=True)))
        context.check_hostname = False
        session = self.handshake(host, context)
        context.check_hostname = True
        registry = self.registry.with_name("other.json")
        registry.write_text(json.dumps({"targets": [{"host": host, "modes": ["quick"]}]}))
        with self.assertRaises(PermissionError):
            analyze_tls_session(session, host, registry)
