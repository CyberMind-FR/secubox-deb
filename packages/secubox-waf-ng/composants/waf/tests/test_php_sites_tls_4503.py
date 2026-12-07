# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Sonde des sites PHP sur une origine TLS (#4503) : HTTPS avec le nom du site en SNI, certificat non vérifié."""
import importlib.machinery
import importlib.util
import ssl
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

ICI = Path(__file__).resolve().parents[1]


def _module():
    chargeur = importlib.machinery.SourceFileLoader("waf_php_sites", str(ICI / "scripts" / "waf-php-sites"))
    spec = importlib.util.spec_from_loader("waf_php_sites", chargeur)
    m = importlib.util.module_from_spec(spec)
    chargeur.exec_module(m)
    return m


class _Php(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        self.send_response(200)
        if self.headers.get("Host") == "kforum.ex.fr":
            self.send_header("X-Powered-By", "PHP/8.4.1")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *a):
        pass


@pytest.fixture
def origine_tls(tmp_path):
    cle, cert = tmp_path / "k.pem", tmp_path / "c.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=autre",
                    "-keyout", str(cle), "-out", str(cert)], check=True, capture_output=True)
    vus = []
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(cert), str(cle))
    ctx.sni_callback = lambda s, nom, c: vus.append(nom)
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Php)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1], vus
    srv.shutdown()


def test_origine_tls_sondee_en_https_avec_sni(origine_tls):
    port, vus = origine_tls
    m = _module()
    m.PORTS_TLS = {port}
    preuve = m.sonder("kforum.ex.fr", ("127.0.0.1", port), time.monotonic() + 5)
    assert preuve == "X-Powered-By: PHP/8.4.1"
    assert vus == ["kforum.ex.fr"]


def test_origine_tls_sans_php(origine_tls):
    port, _ = origine_tls
    m = _module()
    m.PORTS_TLS = {port}
    assert m.sonder("lgm.ex.fr", ("127.0.0.1", port), time.monotonic() + 5) is None


def test_port_443_reconnu():
    assert 443 in _module().PORTS_TLS
