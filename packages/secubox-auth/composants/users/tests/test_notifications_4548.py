# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4548 : options de notification par utilisateur (alertes par courriel, avis de connexion), page Utilisateurs."""
import json

import pytest

from api import notifications as n
from api.redact import redact_user
from test_doit_changer_4533 import box, compte, PAGE  # noqa: F401 — banc partagé
from test_users_aurora_2571 import navigateur, ouvre, ROUTES  # noqa: F401


def test_ancien_enregistrement_defauts_sans_perte():
    u = compte("vieux", email="v@x.org")
    assert "alertes_mail" not in u
    assert n.lire(u) == {"alertes_mail": False, "alertes_categories": [], "avis_connexion": []}
    assert n.appliquer(u) == {} and "alertes_mail" not in u            # lire/appliquer à vide ne réécrit rien
    sortie = redact_user(u)
    assert sortie["alertes_mail"] is False and sortie["avis_connexion"] == [] and sortie["email"] == "v@x.org"


def test_valeur_abimee_retombe_sur_le_defaut_sur():
    assert n.lire({"alertes_mail": "oui", "avis_connexion": ["telepathie"], "alertes_categories": [3]}) == \
        {"alertes_mail": False, "alertes_categories": [], "avis_connexion": []}


def test_validation_canaux_et_categories():
    assert n.normaliser_canaux(["sms", "mail", "sms"]) == ["sms", "mail"]
    with pytest.raises(n.NotificationsError):
        n.normaliser_canaux(["pigeon"])
    with pytest.raises(n.NotificationsError):
        n.normaliser_canaux("mail")
    with pytest.raises(n.NotificationsError):
        n.normaliser_categories(["../etc"])
    with pytest.raises(n.NotificationsError):
        n.normaliser_categories([f"c{i}" for i in range(40)])


def test_point_d_extension_catalogue(monkeypatch):
    monkeypatch.setitem(n.CATEGORIES_ALERTE, "waf", "WAF")
    assert n.normaliser_categories(["waf"]) == ["waf"]
    with pytest.raises(n.NotificationsError):
        n.normaliser_categories(["inconnue"])
    assert n.catalogue()["categories"] == [{"id": "waf", "libelle": "WAF"}]
    assert {"id": "mail", "disponible": True} in n.catalogue()["canaux"]
    assert {"id": "sms", "disponible": False} in n.catalogue()["canaux"]


def test_sans_adresse_pas_de_mail():
    u = {"username": "x", "email": None}
    with pytest.raises(n.NotificationsError):
        n.appliquer(u, alertes_mail=True)
    with pytest.raises(n.NotificationsError):
        n.appliquer(u, avis_connexion=["mail"])
    assert n.appliquer(u, avis_connexion=["sms"]) == {"avis_connexion": ([], ["sms"])}   # SMS mémorisable sans adresse


def test_api_regle_et_audite(box):
    r = box.c.put("/user/bob", json={"email": "bob@x.org", "alertes_mail": True, "avis_connexion": ["mail", "sms"]})
    assert r.status_code == 200
    u = box.u("bob")
    assert u["alertes_mail"] is True and u["avis_connexion"] == ["mail", "sms"] and u["email"] == "bob@x.org"
    assert u["password_hash"] and u["must_change_password"] is False                  # rien d'autre n'a bougé
    out = r.json()["user"]
    assert out["alertes_mail"] is True and out["avis_connexion"] == ["mail", "sms"] and "password_hash" not in out
    a = box.audit()[-1]
    assert a["evenement"] == "notifications_reglees" and a["compte"] == "bob" and a["par"] == "chef"
    assert a["modifications"]["alertes_mail"] == {"avant": False, "apres": True}
    assert "bob@x.org" not in json.dumps(a)


def test_api_inchange_rien_ecrit(box):
    box.c.put("/user/bob", json={"email": "bob@x.org", "alertes_mail": True})
    avant = len(box.audit())
    assert box.c.put("/user/bob", json={"alertes_mail": True}).status_code == 200
    assert len(box.audit()) == avant


def test_api_refus_atomique(box):
    assert box.c.put("/user/bob", json={"email": "b@x.org", "avis_connexion": ["pigeon"]}).status_code == 400
    assert box.c.put("/user/bob", json={"alertes_mail": True}).status_code == 400      # bob n'a pas d'adresse
    u = box.u("bob")
    assert u["email"] is None and "alertes_mail" not in u and "avis_connexion" not in u


def test_api_creation_avec_options_et_refus(box, monkeypatch):
    monkeypatch.setattr(box.m._cs, "conf", lambda: {"services_par_defaut": []})
    r = box.c.post("/user", json={"username": "alice", "email": "a@x.org", "password": "GoodPass!42xyz", "forcer": False,
                                  "alertes_mail": True, "avis_connexion": ["mail"]})
    assert r.status_code == 200 and box.u("alice")["alertes_mail"] is True and box.u("alice")["avis_connexion"] == ["mail"]
    r = box.c.post("/user", json={"username": "carl", "email": "c@x.org", "password": "GoodPass!42xyz", "forcer": False,
                                  "avis_connexion": ["fax"]})
    assert r.status_code == 400 and not any(x["username"] == "carl" for x in json.loads((box.tmp / "users.json").read_text())["users"])


def test_api_catalogue(box):
    d = box.c.get("/notifications/catalogue").json()
    assert d["categories"] == [] and [c["id"] for c in d["canaux"]] == ["mail", "sms", "ntfy"]


def test_page_options_et_catalogues():
    src = PAGE.read_text(encoding="utf-8")
    for ident in ("nAlertesMail", "nAvisMail", "nAvisSms", "nAvisNtfy", "eAlertesMail", "eAvisMail", "eAvisSms", "eAvisNtfy"):
        assert f'id="{ident}"' in src
    assert "lisNotifs('n')" in src and "lisNotifs('e')" in src and "disabled = !a" in src
    cles = {m for m in __import__("re").findall(r'data-i18n="(f\.(?:notifs|alertes[^"]*|avis[^"]*))"', src)}
    assert cles >= {"f.notifs", "f.alertes_mail", "f.avis", "f.avis.bientot", "f.avis.note"}
    for langue in ("en-US", "de-DE", "es-ES", "it-IT"):
        d = json.loads((PAGE.parent / "i18n" / f"{langue}.json").read_text(encoding="utf-8"))
        assert cles <= set(d), (langue, cles - set(d))


def test_page_courriel_grise_sans_adresse(navigateur):
    ctx, p, _, _ = ouvre(navigateur, "http://sbx.test/users/", ROUTES)
    p.wait_for_selector("#cases input", state="attached")
    p.click("#addUser")
    p.wait_for_selector("#pAjout:not([hidden])")
    assert p.is_disabled("#nAvisMail") and p.is_disabled("#nAlertesMail") and not p.is_disabled("#nAvisSms")
    p.fill("#nMail", "zorro@example.org")
    assert not p.is_disabled("#nAvisMail") and not p.is_disabled("#nAlertesMail")
    p.check("#nAvisMail"); p.check("#nAvisSms")
    p.fill("#nMail", "")
    assert p.is_disabled("#nAvisMail") and not p.is_checked("#nAvisMail") and p.is_checked("#nAvisSms")
    ctx.close()
