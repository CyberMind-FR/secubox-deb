# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4548 : avis de connexion par courriel. Jamais bloquant, jamais fautif, seul « mail » part, audité."""
import json
import threading
import time

import pytest

from api import avis_connexion as av
from test_otp_reseau import MDP, env, _login  # noqa: F401 — banc partagé

DETAILS = {"jti": "x", "ip": "192.0.2.7", "user_agent": "Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0"}


@pytest.fixture(autouse=True)
def _propre(tmp_path, monkeypatch):
    monkeypatch.setenv("SECUBOX_AUDIT_LOG", str(tmp_path / "audit-sbx.log"))
    monkeypatch.setenv("SECUBOX_AUTH_LANGUES", str(tmp_path / "langues.json"))
    monkeypatch.setenv("SECUBOX_LANGUE_DEFAUT", str(tmp_path / "defaut.toml"))
    av._ENVOIS.clear()
    yield tmp_path


def audit(tmp):
    p = tmp / "audit-sbx.log"
    return [json.loads(x) for x in p.read_text().splitlines()] if p.exists() else []


def compte(**k):
    return {"username": "bob", "email": "bob@example.org", "enabled": True, "avis_connexion": ["mail"], **k}


def test_ua_abrege():
    assert av.abreger_ua(DETAILS["user_agent"]) == "Firefox 131 / Linux"
    assert av.abreger_ua("") == "?"
    assert "\n" not in av.abreger_ua("a\r\nb" * 100) and len(av.abreger_ua("z" * 500)) <= 80


def test_contenu_utilisateur_date_ip_agent_2fa():
    sujet, corps = av.composer("bob", dict(DETAILS, second_facteur=True), "fr-FR")
    assert "SecuBox" in sujet
    for attendu in ("bob", "192.0.2.7", "Firefox 131", "UTC", "Second facteur : oui"):
        assert attendu in corps
    assert "Second facteur : non" in av.composer("bob", DETAILS, "fr-FR")[1]
    assert "Second factor : yes" in av.composer("bob", dict(DETAILS, second_facteur=True), "en-US")[1]


def test_envoie_par_mail_et_audite(_propre):
    sortie = []
    r = av.notifier("bob", DETAILS, lire_compte=lambda n: compte(), envoyer=lambda *a: sortie.append(a))
    assert r == "envoye" and sortie[0][0] == "bob@example.org"
    ev = audit(_propre)[-1]
    assert ev["evenement"] == "avis_connexion_envoye" and ev["compte"] == "bob" and ev["canal"] == "mail"
    assert "bob@example.org" not in json.dumps(ev)           # l'adresse n'entre jamais au journal


@pytest.mark.parametrize("c", [compte(avis_connexion=[]), compte(avis_connexion=["sms", "ntfy"]), {"username": "bob", "email": "b@x.org"},
                               compte(enabled=False)])
def test_rien_sans_canal_mail(c, _propre):
    sortie = []
    assert av.notifier("bob", DETAILS, lire_compte=lambda n: c, envoyer=lambda *a: sortie.append(a)) is None
    assert sortie == []                                      # SMS / ntfy : stockés, jamais émis


def test_sans_adresse_rien_ne_part_audite(_propre):
    sortie = []
    r = av.notifier("bob", DETAILS, lire_compte=lambda n: compte(email=None), envoyer=lambda *a: sortie.append(a))
    assert r is None and sortie == [] and audit(_propre)[-1]["evenement"] == "avis_connexion_sans_adresse"


def test_relais_en_panne_ne_leve_pas(_propre):
    def casse(*a):
        raise ConnectionRefusedError("relais")
    assert av.notifier("bob", DETAILS, lire_compte=lambda n: compte(), envoyer=casse) == "echec"
    assert audit(_propre)[-1]["evenement"] == "avis_connexion_echec"
    assert av.notifier("bob", DETAILS, lire_compte=lambda n: 1 / 0) is None        # filet


def test_plafond_par_heure(_propre):
    r = [av.notifier("bob", DETAILS, lire_compte=lambda n: compte(), envoyer=lambda *a: None, maintenant=1000.0 + i)
         for i in range(av.MAX_PAR_HEURE + 2)]
    assert r.count("envoye") == av.MAX_PAR_HEURE and r[-1] == "limite"
    assert av.notifier("bob", DETAILS, lire_compte=lambda n: compte(), envoyer=lambda *a: None, maintenant=5000.0) == "envoye"


def test_declencher_rend_la_main_pendant_un_envoi_lent(_propre):
    libre, entre = threading.Event(), threading.Event()

    def lent(*a):
        entre.set()
        libre.wait(5)
    t0 = time.monotonic()
    fil = av.declencher("bob", DETAILS, lire_compte=lambda n: compte(), envoyer=lent)
    assert time.monotonic() - t0 < 0.5 and entre.wait(2) and fil.is_alive()
    libre.set(); fil.join(2)


def test_sources_non_humaines_ignorees():
    assert av.declencher("kiosque", dict(DETAILS, source="console"), lire_compte=lambda n: compte()) is None
    assert av.declencher("x", dict(DETAILS, source="delegation"), lire_compte=lambda n: compte()) is None


def test_plafond_de_fils(_propre):
    pris = [av._FILS.acquire(blocking=False) for _ in range(av.MAX_FILS)]
    try:
        assert av.declencher("bob", DETAILS, lire_compte=lambda n: compte()) is None
        assert audit(_propre)[-1]["evenement"] == "avis_connexion_abandonne"
    finally:
        for _ in pris:
            av._FILS.release()


def test_connexion_envoie_l_avis_sans_attendre(env, monkeypatch):
    """Bout en bout : le jeton est émis, l'avis part en arrière-plan (2FA non pour un mot de passe seul)."""
    c, tmp = env
    users = tmp / "users.json"
    doc = json.loads(users.read_text())
    for u in doc["users"]:
        if u["username"] == "neuf":
            u["email"], u["avis_connexion"] = "neuf@example.org", ["mail", "sms"]
    users.write_text(json.dumps(doc))
    recu, fini = [], threading.Event()

    def envoi(dest, sujet, corps):
        recu.append((dest, corps)); fini.set()
    monkeypatch.setattr(av, "_envoyer_mail", envoi)
    r = _login(c, "neuf", lan="1")
    assert r.get("access_token")
    assert fini.wait(3), "avis non envoyé"
    assert recu[0][0] == "neuf@example.org" and "Second facteur : non" in recu[0][1]


def test_echec_d_envoi_ne_casse_pas_la_connexion(env, monkeypatch):
    c, tmp = env
    users = tmp / "users.json"
    doc = json.loads(users.read_text())
    for u in doc["users"]:
        if u["username"] == "neuf":
            u["email"], u["avis_connexion"] = "neuf@example.org", ["mail"]
    users.write_text(json.dumps(doc))
    appele = threading.Event()

    def casse(*a):
        appele.set()
        raise OSError("relais absent")
    monkeypatch.setattr(av, "_envoyer_mail", casse)
    r = _login(c, "neuf", lan="1")
    assert r.get("access_token") and appele.wait(3)
