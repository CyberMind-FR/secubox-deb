# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Sondes de joignabilité polies et espacées (#4642, partie 4) : faux serveurs locaux TLS, SMTP, IMAP qui vérifient
une fin de session propre ; cache : deux relevés rapprochés = une seule connexion par destination."""
import os
import shutil
import socket
import ssl
import subprocess
import threading

import pytest

from test_dmzctl_4484 import _module, _racine

pytestmark = pytest.mark.skipif(os.geteuid() == 0, reason="la racine substituée n'est honorée que hors root")


def _serveur(gestion):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(1)
    vu = {}

    def tourner():
        c, _ = s.accept()
        c.settimeout(5)
        try:
            gestion(c, vu)
        finally:
            c.close()
            s.close()
    th = threading.Thread(target=tourner, daemon=True)
    th.start()
    return s.getsockname()[1], th, vu


def _lignes(c):
    return c.makefile("rb")


def test_smtp_banniere_puis_quit(tmp_path):
    m = _module(_racine(tmp_path))

    def g(c, vu):
        c.sendall(b"220-mx.essai ESMTP\r\n220 pret\r\n")
        vu["recu"] = _lignes(c).readline()
        c.sendall(b"221 2.0.0 Bye\r\n")
        vu["fin"] = c.recv(10)
    port, th, vu = _serveur(g)
    assert m.sonde_polie("127.0.0.1", port, proto="smtp") is True
    th.join(5)
    assert vu["recu"] == b"QUIT\r\n" and vu["fin"] == b""


def test_imap_banniere_puis_logout(tmp_path):
    m = _module(_racine(tmp_path))

    def g(c, vu):
        c.sendall(b"* OK IMAP pret\r\n")
        vu["recu"] = _lignes(c).readline()
        c.sendall(b"* BYE\r\na1 OK LOGOUT completed\r\n")
        vu["fin"] = c.recv(10)
    port, th, vu = _serveur(g)
    assert m.sonde_polie("127.0.0.1", port, proto="imap") is True
    th.join(5)
    assert vu["recu"] == b"a1 LOGOUT\r\n" and vu["fin"] == b""


@pytest.mark.skipif(not shutil.which("openssl"), reason="openssl absent")
def test_tls_poignee_complete_et_close_notify(tmp_path):
    m = _module(_racine(tmp_path))
    cle, cert = tmp_path / "k.pem", tmp_path / "c.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=essai", "-days", "1",
                    "-keyout", str(cle), "-out", str(cert)], check=True, capture_output=True)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(cert), str(cle))

    def g(c, vu):
        t = ctx.wrap_socket(c, server_side=True)
        vu["poignee"] = True
        vu["donnees"] = t.recv(10)      # b"" : close_notify reçu (fin TLS propre, pas une coupure TCP)
        t.unwrap()
    port, th, vu = _serveur(g)
    assert m.sonde_polie("127.0.0.1", port, proto="tls") is True
    th.join(5)
    assert vu.get("poignee") and vu["donnees"] == b""


def test_injoignable(tmp_path):
    m = _module(_racine(tmp_path))
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    assert m.sonde_polie("127.0.0.1", port, proto="smtp", delai=1) is False


def test_cache_deux_releves_une_connexion(tmp_path, monkeypatch):
    m = _module(_racine(tmp_path))
    appels = []
    monkeypatch.setattr(m, "joignable", lambda ip, p, delai=3.0: appels.append((ip, p)) or True)
    r = m.charger_reglage()
    a = m.sondes(r, maintenant=1000.0)
    n = len(appels)
    assert n > 0 and a["courrier-lgm2"]["465"] is True
    b = m.sondes(r, maintenant=1060.0)                     # une minute plus tard : rien de neuf
    assert len(appels) == n and b == a
    assert oct(m.SONDES_CACHE.stat().st_mode & 0o777) == "0o600"
    m.sondes(r, maintenant=1000.0 + m.SONDE_INTERVALLE_S)  # intervalle écoulé : une sonde par destination
    assert len(appels) == 2 * n
    m.sondes(r, forcer=True, maintenant=1000.0 + m.SONDE_INTERVALLE_S + 1)   # geste admin
    assert len(appels) == 3 * n
