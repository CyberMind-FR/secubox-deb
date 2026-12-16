# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4781 : accès à l'administration public ou réservé au LAN et au maillage — API, anti-verrouillage, verbe wafctl."""
import json
import subprocess
from pathlib import Path

from .test_modes_3741 import c  # noqa: F401 — fixture de l'API (faux ctl)

ICI = Path(__file__).resolve().parents[1]
WAFCTL = ICI / "scripts" / "wafctl"
SUDOERS = ICI / "sudoers" / "secubox-waf"
ECRIRE = ["sudo", "-n", "/usr/sbin/wafctl", "acces-admin", "ecrire"]


def test_ecriture_refusee_sans_jwt(c):
    c.waf.app.dependency_overrides.clear()
    assert c.post("/acces-admin", json={"mode": "local"}).status_code in (401, 403)


def test_lecture_et_valeurs(c):
    c.ctl.reponses[("wafctl", "acces-admin", "lire")] = (0, {"ok": True, "mode": "public", "hotes": ["admin.x.in"], "reserves": []})
    assert c.get("/acces-admin").json()["mode"] == "public"
    assert c.post("/acces-admin", json={"mode": "ferme"}).status_code == 422
    assert c.post("/acces-admin", json={"mode": "local", "autre": 1}).status_code == 422


def test_local_depuis_le_lan_sans_confirmation(c):
    r = c.post("/acces-admin", json={"mode": "local"}, headers={"X-Forwarded-For": "192.168.1.20"})
    assert r.status_code == 200 and c.ctl.appels[-1] == (ECRIRE, {"acteur": "admin", "mode": "local"})
    assert "waf-acces-admin" in c.audit.read_text()


def test_ipv4_mappee_reconnue(c):
    assert c.post("/acces-admin", json={"mode": "local"}, headers={"X-Forwarded-For": "::ffff:192.168.1.9"}).status_code == 200


def test_local_depuis_le_maillage_sans_confirmation(c):
    assert c.post("/acces-admin", json={"mode": "local"}, headers={"X-Forwarded-For": "10.10.0.1"}).status_code == 200


def test_anti_verrouillage_depuis_internet(c):
    r = c.post("/acces-admin", json={"mode": "local"}, headers={"X-Forwarded-For": "82.67.100.75"})
    assert r.status_code == 409 and r.json()["detail"]["motif"] == "verrouillage" and c.ctl.appels == []
    # adresse forgée à gauche : seule la droite (ajoutée par HAProxy) compte
    r = c.post("/acces-admin", json={"mode": "local"}, headers={"X-Forwarded-For": "192.168.1.5, 82.67.100.75"})
    assert r.status_code == 409
    r = c.post("/acces-admin", json={"mode": "local", "confirmer": True}, headers={"X-Forwarded-For": "82.67.100.75"})
    assert r.status_code == 200 and c.ctl.appels[-1][0] == ECRIRE


def test_public_jamais_bloque(c):
    r = c.post("/acces-admin", json={"mode": "public"}, headers={"X-Forwarded-For": "82.67.100.75"})
    assert r.status_code == 200 and c.ctl.appels[-1] == (ECRIRE, {"acteur": "admin", "mode": "public"})


def test_sudoers_lignes_exactes():
    texte = SUDOERS.read_text()
    assert "/usr/sbin/wafctl acces-admin lire" in texte and "/usr/sbin/wafctl acces-admin ecrire" in texte
    assert "acces-admin *" not in texte


def test_verbe_wafctl(tmp_path):
    script = WAFCTL.read_text()
    for var, val in (("HOTES_LOCAUX", tmp_path / "hotes-locaux.json"), ("ROUTES_HAPROXY", tmp_path / "routes.json"),
                     ("AUDIT_SECUBOX", tmp_path / "audit.log")):
        lignes = [f'{var}="{val}"' if ln.startswith(f"{var}=") else ln for ln in script.splitlines()]
        script = "\n".join(lignes)
    w = tmp_path / "wafctl"
    w.write_text(script)
    (tmp_path / "audit.log").write_text("")
    (tmp_path / "routes.json").write_text(json.dumps({"admin.gk1.secubox.in": ["127.0.0.1", 9080],
                                                      "hall.gk1.secubox.in": ["127.0.0.1", 1],
                                                      "administration.x.in": ["127.0.0.1", 2]}))

    def lancer(verbe, entree=""):
        r = subprocess.run(["bash", str(w), "acces-admin", verbe], input=entree, capture_output=True, text=True)
        return r.returncode, json.loads(r.stdout.strip().splitlines()[-1])

    assert lancer("lire") == (0, {"ok": True, "mode": "public", "hotes": ["admin.gk1.secubox.in"], "reserves": []})
    code, sortie = lancer("ecrire", '{"mode": "local", "acteur": "gk"}')
    assert code == 0 and sortie["mode"] == "local"
    assert json.loads((tmp_path / "hotes-locaux.json").read_text()) == ["admin.*"] and sortie["hotes"] == ["admin.gk1.secubox.in"]
    assert lancer("ecrire", '{"mode": "ouvert"}')[0] == 2
    code, sortie = lancer("ecrire", '{"mode": "public"}')
    assert code == 0 and json.loads((tmp_path / "hotes-locaux.json").read_text()) == []
    assert (tmp_path / "hotes-locaux.json.precedent").exists()
    audit = [json.loads(ln) for ln in (tmp_path / "audit.log").read_text().splitlines()]
    assert [a["result"] for a in audit] == ["ok", "refus", "ok"] and audit[0]["acteur"] == "gk"
