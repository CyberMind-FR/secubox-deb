# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Rejeu réseau d'une session vers la victime (ref #4637) : serveur telnet factice local."""
import ipaddress
import json
import socket
import threading
import time

import pytest

from devicelab import rejeu_reseau
from sas_banc import rejeu


@pytest.fixture(autouse=True)
def _pont_local(request, monkeypatch):
    """Les tests du faux serveur local simulent le pont par 127.0.0.0/24 ; les tests « hors_pont » gardent le vrai."""
    if "hors_pont" in request.node.name or request.node.name == "test_cible_injoignable_ne_pend_pas":
        return
    monkeypatch.setattr(rejeu_reseau, "PONT", ipaddress.ip_network("127.0.0.0/24"))
    monkeypatch.setattr(rejeu_reseau, "PASSERELLE", ipaddress.ip_address("127.0.0.254"))


class FauxTelnet:
    def __init__(self, reponse=lambda c: c, muet=False):
        self.reponse, self.muet, self.recu = reponse, muet, []
        self.srv = socket.socket()
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(2)
        self.adresse = self.srv.getsockname()
        threading.Thread(target=self._servir, daemon=True).start()

    def _servir(self):
        try:
            c, _ = self.srv.accept()
        except OSError:
            return
        with c:
            c.sendall(b"\xff\xfd\x01login: ")
            tampon = b""
            while True:
                try:
                    d = c.recv(4096)
                except OSError:
                    return
                if not d:
                    return
                tampon += d
                while b"\n" in tampon:
                    ligne, tampon = tampon.split(b"\n", 1)
                    ligne = ligne.strip(b"\r")
                    while ligne.startswith(b"\xff"):  # réponses de négociation collées à la ligne
                        ligne = ligne[3:]
                    self.recu.append(ligne.decode())
                    if not self.muet:
                        c.sendall(self.reponse(ligne.decode()).encode() + b"\r\n# ")

    def fermer(self):
        self.srv.close()


@pytest.fixture
def faux_telnet():
    f = FauxTelnet()
    yield f
    f.fermer()


@pytest.fixture
def faux_telnet_ip():
    f = FauxTelnet(lambda c: "inet 192.168.1.1/24")
    yield f
    f.fermer()


def _info(*cmds):
    return {"session": "s1", "decor": "d", "debut": None,
            "commandes": [{"n": i + 1, "commande": c, "t": None} for i, c in enumerate(cmds)]}


@pytest.fixture
def session_jsonl():
    lignes = [{"type": "debut", "session": "s1", "decor": "d", "t": "2026-12-01T10:00:00Z"},
              {"type": "commande", "commande": "uname -a", "t": "2026-12-01T10:00:01Z"},
              {"type": "commande", "commande": "cat /etc/passwd", "t": "2026-12-01T10:00:02Z"}]
    return ("\n".join(json.dumps(x) for x in lignes) + "\n").encode()


def test_rejoue_les_commandes(faux_telnet, session_jsonl):
    info = rejeu.lire_bruts(session_jsonl)
    sc = rejeu_reseau.rejouer(faux_telnet.adresse, info, duree=10, repere=(0.0, 0.0))
    assert sc["format"] == "secubox-sas-banc/scenario/1"
    assert [e["commande"] for e in sc["etapes"]] == [c["commande"] for c in info["commandes"]]
    assert all(e["jouee"] for e in sc["etapes"])
    assert faux_telnet.recu == ["uname -a", "cat /etc/passwd"]
    assert "uname -a" in sc["etapes"][0]["sortie"]
    assert sc["interrompu_a"] is None


def test_cible_injoignable_ne_pend_pas():
    t = time.monotonic()
    sc = rejeu_reseau.rejouer(("10.102.0.2", 23), _info("ls"), duree=2, repere=(0.0, 0.0))
    assert sc["erreur"] == "cible_injoignable"
    assert sc["etapes"] == []
    assert time.monotonic() - t < 6


def test_port_ferme_local():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    assert rejeu_reseau.rejouer(("127.0.0.1", port), _info("ls"), duree=2, repere=(0.0, 0.0))["erreur"] == "cible_injoignable"


def test_reponse_avec_ip_est_conservee_brute(faux_telnet_ip):
    sc = rejeu_reseau.rejouer(faux_telnet_ip.adresse, _info("ip a"), duree=5, repere=(0.0, 0.0))
    assert "192.168.1.1" in sc["etapes"][0]["sortie"]


def test_negociation_telnet_non_affichee(faux_telnet):
    sc = rejeu_reseau.rejouer(faux_telnet.adresse, _info("id"), duree=5, repere=(0.0, 0.0))
    assert "\xff" not in sc["etapes"][0]["sortie"]


def test_duree_bornee_interrompt_et_marque(monkeypatch):
    f = FauxTelnet(muet=True)
    try:
        t = time.monotonic()
        sc = rejeu_reseau.rejouer(f.adresse, _info(*"abcdefghijklmnop"), duree=2, repere=(0.0, 0.0))
        assert time.monotonic() - t < 5
        assert sc["interrompu_a"] is not None
        assert not all(e["jouee"] for e in sc["etapes"])
        assert len(sc["etapes"]) == 16
    finally:
        f.fermer()


def test_reponse_plafonnee():
    f = FauxTelnet(lambda c: "x" * (3 * rejeu_reseau.SORTIE_MAX))
    try:
        sc = rejeu_reseau.rejouer(f.adresse, _info("x"), duree=5, repere=(0.0, 0.0))
        assert len(sc["etapes"][0]["sortie"]) <= rejeu_reseau.SORTIE_MAX
    finally:
        f.fermer()


def test_commande_multiligne_refusee_non_envoyee(faux_telnet):
    sc = rejeu_reseau.rejouer(faux_telnet.adresse, _info("ls\nreboot", "id"), duree=5, repere=(0.0, 0.0))
    assert faux_telnet.recu == ["id"]
    assert sc["etapes"][0]["jouee"] is False
    assert sc["etapes"][1]["jouee"] is True


@pytest.mark.parametrize("hote", ["victime.example", "localhost", "192.168.1.1", "10.66.0.5", "10.102.0.1",
                                  "10.102.0.0", "10.102.0.255", "10.102.1.5", "::1", "fd00::2", "::ffff:10.102.0.2"])
def test_cible_hors_pont_refusee_sans_connexion(hote, monkeypatch):
    def interdit(*a, **k):
        raise AssertionError("socket ouverte")
    monkeypatch.setattr(socket, "create_connection", interdit)
    monkeypatch.setattr(socket, "getaddrinfo", interdit)
    sc = rejeu_reseau.rejouer((hote, 23), _info("ls"), duree=2, repere=(0.0, 0.0))
    assert sc == {"erreur": "cible_hors_pont", "etapes": []}


def test_cible_du_pont_acceptee_hors_pont_test(monkeypatch):
    appels = []
    monkeypatch.setattr(socket, "create_connection", lambda *a, **k: appels.append(a) or (_ for _ in ()).throw(OSError()))
    assert rejeu_reseau.rejouer(("10.102.0.2", 23), _info("ls"), duree=2, repere=(0.0, 0.0))["erreur"] == "cible_injoignable"
    assert appels
