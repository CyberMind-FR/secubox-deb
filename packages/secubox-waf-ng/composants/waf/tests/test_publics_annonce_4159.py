# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4159 — Annonce publique : wafctl publics réel (double tampon, retour arrière, audit), routes de l'API
(gardes, validation, appels exacts) et aperçu identique au rendu de sbxwaf (rendus de référence communs)."""
import json
import re
import subprocess
import tomllib
from datetime import datetime, timezone
from pathlib import Path

import pytest

from .test_modes_3741 import c  # noqa: F401 — fixture de l'API (faux ctl)

ICI = Path(__file__).resolve().parents[1]
LIVRES = ICI / "config" / "publics"
REFERENCE = Path(__file__).resolve().parent / "donnees" / "publics-rendu"
ROBOTS_IA = [x.strip() for x in (LIVRES / "robots-ia.liste").read_text().splitlines() if x.strip() and not x.startswith("#")]

REGLAGES = {"ia": "refuser", "moteurs": "admettre", "contact": ["mailto:secu@exemple.fr"], "langues": "fr, en",
            "humains": "Équipe : l'atelier \"Couture\"\nContact : bonjour@exemple.fr",
            "politique_tdm": "", "vhosts": {"prive.exemple": {"ia": "admettre", "moteurs": "refuser"}}}


# ── wafctl publics, réel, sur de faux chemins ────────────────────────────

@pytest.fixture
def ctl(tmp_path):
    (tmp_path / "audit.log").touch()
    (tmp_path / "waf").mkdir()
    s = (ICI / "scripts" / "wafctl").read_text()
    for var, val in (("AUDIT_SECUBOX", tmp_path / "audit.log"), ("PUBLICS_TOML", tmp_path / "waf" / "publics.toml"),
                     ("PUBLICS_DOSSIERS", f"{tmp_path / 'waf' / 'publics'}:{LIVRES}"),
                     ("PUBLICS_ROBOTS_IA", LIVRES / "robots-ia.liste")):
        s, n = re.subn(rf'^{var}=.*$', f'{var}="{val}"', s, count=1, flags=re.M)
        assert n == 1, var
    (tmp_path / "wafctl").write_text(s)

    def lance(*args, entree=None):
        corps = json.dumps(entree).encode() if entree is not None else b""
        r = subprocess.run(["bash", str(tmp_path / "wafctl"), *args], input=corps, capture_output=True, timeout=60,
                           check=False)
        return r.returncode, json.loads(r.stdout.decode().strip().splitlines()[-1])
    lance.fichier = tmp_path / "waf" / "publics.toml"
    lance.audits = lambda: [json.loads(x) for x in (tmp_path / "audit.log").read_text().splitlines()]
    return lance


def test_lister_sans_fichier_defauts_modeles_et_liste(ctl):
    rc, d = ctl("publics", "lister")
    assert rc == 0 and d["present"] is False and d["valide"] is True
    assert d["reglages"] == {"ia": "refuser", "moteurs": "admettre", "contact": [], "langues": "fr, en", "humains": "",
                             "politique_tdm": "", "vhosts": {}}
    assert set(d["modeles"]) == {"robots.txt", "humans.txt", "security.txt.modele", "tdmrep.json.modele"} and d["robots_ia"] == ROBOTS_IA
    assert ctl.audits() == [] and not ctl.fichier.exists()


def test_ecrire_double_tampon_toml_lisible_et_audit(ctl):
    rc, d = ctl("publics", "ecrire", entree={"acteur": "admin", "reglages": REGLAGES})
    assert rc == 0 and d["reglages"] == REGLAGES
    lu = tomllib.loads(ctl.fichier.read_text())
    assert lu["vhost"] == {"prive.exemple": {"ia": "admettre", "moteurs": "refuser"}} and lu["humains"] == REGLAGES["humains"]
    assert oct(ctl.fichier.stat().st_mode & 0o777) == "0o640"
    assert not list(ctl.fichier.parent.glob(".publics.*"))                    # aucune ombre laissée
    a = ctl.audits()[-1]
    assert a["action"] == "waf-publics" and a["result"] == "ok" and a["acteur"] == "admin" and "exceptions=1" in a["detail"]
    # Deuxième écriture : copie de retour de la précédente, relecture par lister.
    rc, _ = ctl("publics", "ecrire", entree={"acteur": "admin", "reglages": {**REGLAGES, "ia": "admettre"}})
    assert rc == 0 and tomllib.loads((ctl.fichier.parent / "publics.toml.precedent").read_text())["ia"] == "refuser"
    assert ctl("publics", "lister")[1]["reglages"]["ia"] == "admettre"


@pytest.mark.parametrize("mauvais", [
    {"ia": "peut-être"},
    {"moteurs": "oui"},
    {"contact": ["mailto:a@b.fr\nExpires: 2099"]},
    {"contact": ["securite@exemple.fr"]},
    {"humains": "a\x07b"},
    {"vhosts": {"A B": {"ia": "refuser"}}},
    {"vhosts": {"a.fr": {"ia": "jamais"}}},
    {"inconnu": 1},
    {"politique_tdm": "http://exemple.fr/tdm"},
])
def test_ecrire_refuse_sans_rien_toucher(ctl, mauvais):
    ctl("publics", "ecrire", entree={"acteur": "admin", "reglages": REGLAGES})
    avant = ctl.fichier.read_bytes()
    rc, d = ctl("publics", "ecrire", entree={"acteur": "admin", "reglages": {**REGLAGES, **mauvais}})
    assert rc == 2 and d["ok"] is False and ctl.fichier.read_bytes() == avant
    assert ctl.audits()[-1]["result"] == "refus"


def test_fichier_invalide_signale_par_lister(ctl):
    ctl.fichier.write_text('ia = "peut-être"\n')
    rc, d = ctl("publics", "lister")
    assert rc == 0 and d["present"] is True and d["valide"] is False and d["erreur"]


def test_fichier_ecrit_lu_par_le_lecteur_de_sbxwaf():
    """Le fichier produit reste dans le sous-ensemble lu par sbxwaf : une ligne par valeur, chaînes de base."""
    s = (ICI / "scripts" / "wafctl").read_text()
    assert "json.dumps(v, ensure_ascii=False)" in s and "tomllib" in s


# ── génération : identique aux rendus de sbxwaf ─────────────────────────

def test_apercu_identique_aux_rendus_de_reference():
    from api import publics as p
    r = p.valider({k: v for k, v in tomllib.loads((REFERENCE / "publics.toml").read_text()).items() if k != "vhost"}
                  | {"vhosts": tomllib.loads((REFERENCE / "publics.toml").read_text())["vhost"]})
    fixe = datetime(2026, 12, 1, tzinfo=timezone.utc)
    refs = sorted(REFERENCE.glob("*.attendu"))
    assert len(refs) == 7
    for ref in refs:
        hote, nom = ref.name[:-len(".attendu")].split("--")
        modele = p.retirer_entete((LIVRES / nom).read_text())
        assert p.rendre(nom, modele, r, hote, ROBOTS_IA, fixe) == ref.read_text(), ref.name


def test_security_txt_absent_sans_contact():
    from api import publics as p
    r = p.valider({})
    assert p.rendre("security.txt.modele", "x", r, "a.fr", ROBOTS_IA, datetime.now(timezone.utc)) is None


# ── API ──────────────────────────────────────────────────────────────────

def _lister(reglages=None, **extra):
    return {"ok": True, "present": True, "valide": True, "erreur": None, "reglages": reglages or REGLAGES,
            "modeles": {n: (LIVRES / n).read_text() for n in ("robots.txt", "humans.txt", "security.txt.modele", "tdmrep.json.modele")},
            "robots_ia": ROBOTS_IA, **extra}


@pytest.fixture
def api(c):  # noqa: F811
    from api import publics as p
    p._invalider()
    c.ctl.reponses[("wafctl", "publics", "lister")] = (0, _lister())
    yield c
    p._invalider()


def test_gardes(api):
    api.waf.app.dependency_overrides.clear()
    assert api.post("/publics", json=REGLAGES).status_code in (401, 403)
    # Lectures : garde require_lecture posée sur chaque route GET (son verdict dépend du réseau appelant).
    from api import publics as p
    from secubox_core.auth import require_jwt, require_lecture
    gardes = {(r.path, m): {d.call for d in r.dependant.dependencies} for r in p.router.routes for m in r.methods}
    assert require_lecture in gardes[("/publics", "GET")] and require_lecture in gardes[("/publics/apercu", "GET")]
    assert require_jwt in gardes[("/publics", "POST")]


def test_lecture_et_compteurs_du_releve(api):
    api.m.STATS7J_CACHE.write_text(json.dumps({"genere_le": "2026-12-01T09:00:00+00:00", "categories": {
        "ai_crawler": {"touches": 41, "par_jour": [1, 2, 3, 5, 8, 10, 12]},
        "robots_contournement": {"touches": 3, "par_jour": [0, 0, 1, 0, 0, 2, 0]}}}))
    v = api.get("/publics").json()
    assert v["reglages"] == REGLAGES and v["valide"] is True and v["robots_ia"] == ROBOTS_IA
    assert v["compteurs"]["ia_vues_7j"] == 41 and v["compteurs"]["contournements_7j"] == 3
    assert v["compteurs"]["contournements_par_jour"] == [0, 0, 1, 0, 0, 2, 0]
    api.get("/publics")
    assert [a for a in api.ctl.appels if a[0][3] == "publics"] == [
        (["sudo", "-n", "/usr/sbin/wafctl", "publics", "lister"], None)]            # mémoire courte : un seul appel


def test_compteurs_absents_jamais_zero(api):
    v = api.get("/publics").json()["compteurs"]
    assert v["ia_vues_7j"] is None and v["contournements_7j"] is None


def test_apercu_rend_le_texte_exact(api):
    r = api.get("/publics/apercu", params={"hote": "prive.exemple", "reglages": json.dumps(REGLAGES)})
    assert r.status_code == 200
    f = r.json()["fichiers"]
    assert "ai-train=yes\nDisallow: /\n" in f["robots.txt"] and "PetalBot\nDisallow: /api/\n" in f["robots.txt"]
    assert "SPDX" not in f["robots.txt"] and f["security.txt"].startswith("Contact: mailto:secu@exemple.fr\nExpires: ")
    assert 'Équipe : l\'atelier "Couture"' in f["humans.txt"]
    sans = api.get("/publics/apercu", params={"hote": "a.fr", "reglages": json.dumps({**REGLAGES, "contact": []})})
    assert sans.json()["fichiers"]["security.txt"] is None
    assert api.get("/publics/apercu", params={"hote": "a b", "reglages": "{}"}).status_code == 422
    assert api.get("/publics/apercu", params={"reglages": json.dumps({"ia": "x"})}).status_code == 422


def test_ecriture_appel_exact_validation_et_audit(api):
    api.ctl.reponses[("wafctl", "publics", "ecrire")] = (0, {"ok": True, "reglages": REGLAGES})
    corps = {**REGLAGES, "vhosts": {"Prive.Exemple": {"ia": "admettre", "moteurs": "refuser"}}}
    r = api.post("/publics", json=corps)
    assert r.status_code == 200 and r.json()["reglages"] == REGLAGES
    assert (["sudo", "-n", "/usr/sbin/wafctl", "publics", "ecrire"], {"acteur": "admin", "reglages": REGLAGES}) in api.ctl.appels
    actions = [json.loads(x) for x in api.audit.read_text().splitlines()]
    assert [a["action"] for a in actions] == ["waf-publics", "waf-publics"]
    assert "intention" in actions[0]["detail"] and actions[1]["detail"].startswith("ok ")


@pytest.mark.parametrize("mauvais", [
    {"ia": "peut-être"},
    {"moteurs": "parfois"},
    {"contact": ["mailto:a@b.fr\nExpires: 2099-01-01T00:00:00Z"]},
    {"contact": "https://exemple.fr/a\r\nContact: x"},
    {"humains": "x" * 2001},
    {"vhosts": {"a.fr": {"ia": "jamais"}}},
    {"vhosts": {"a;b": {"ia": "refuser"}}},
    {"autre": True},
    {"politique_tdm": "https://exemple.fr/a\nb"},
])
def test_ecriture_refusee_avant_wafctl(api, mauvais):
    r = api.post("/publics", json={**REGLAGES, **mauvais})
    assert r.status_code == 422
    assert not [a for a in api.ctl.appels if a[0][3:5] == ["publics", "ecrire"]]


def test_refus_de_wafctl_propage_et_audite(api):
    api.ctl.reponses[("wafctl", "publics", "ecrire")] = (3, {"ok": False, "erreur": "relecture en écart : retour arrière fait"})
    r = api.post("/publics", json=REGLAGES)
    assert r.status_code == 409 and "retour arrière" in r.json()["detail"]["erreur"]
    assert "refus 409" in [json.loads(x) for x in api.audit.read_text().splitlines()][-1]["detail"]


def test_sudoers_lignes_exactes():
    s = (ICI / "sudoers" / "secubox-waf").read_text()
    assert "/usr/sbin/wafctl publics lister" in s and "/usr/sbin/wafctl publics ecrire" in s
    assert "wafctl publics *" not in s


def test_exemple_livre_valide_une_fois_decommente():
    from api import publics as p
    txt = (ICI / "config" / "publics.toml.exemple").read_text()
    bloc = txt[txt.index('# ia = "refuser"'):]
    lu = tomllib.loads("\n".join(x[2:] if x.startswith("# ") else "" for x in bloc.splitlines()))
    r = p.valider({k: v for k, v in lu.items() if k != "vhost"} | {"vhosts": lu["vhost"]})
    assert r["vhosts"] == {"blog.exemple.fr": {"ia": "admettre"}, "prive.exemple.fr": {"moteurs": "refuser"}}
    assert "\n" in r["humains"]


def test_content_signal_et_tdmrep_selon_les_options(api):
    def apercu(hote, **r):
        return api.get("/publics/apercu", params={"hote": hote, "reglages": json.dumps({**REGLAGES, **r})}).json()["fichiers"]
    f = apercu("site.exemple")
    assert "User-agent: *\nContent-Signal: search=yes, ai-input=no, ai-train=no\nDisallow: /api/" in f["robots.txt"]
    assert json.loads(f["tdmrep.json"]) == [{"location": "/*", "tdm-reservation": 1}]            # pas de tdm-policy inventée
    f = apercu("site.exemple", politique_tdm="https://exemple.fr/tdm")
    assert json.loads(f["tdmrep.json"])[0]["tdm-policy"] == "https://exemple.fr/tdm"
    f = apercu("prive.exemple")                                                                    # IA admises, moteurs refusés
    assert "Content-Signal: search=no, ai-input=yes, ai-train=yes\nDisallow: /\n" in f["robots.txt"] and f["tdmrep.json"] is None
