# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4757, 0.1.2 — échecs constatés sur gk1 et gk6 (15/12), et rôle de nœud détecté par le maillage."""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from test_sites_miroir_4757 import _cle, _publier_puis_noeud

ICI = Path(__file__).resolve().parent.parent
CYCLE = (ICI / "debian" / "secubox-sites-miroir.service").read_text()
POSER = (ICI / "debian" / "secubox-sites-miroir-poser.service").read_text()


def _directive(unite: str, cle: str) -> list:
    return [m.group(1).strip() for m in re.finditer(rf"^{cle}=(.*)$", unite, re.M)]


def _audit(tmp_path):
    return [json.loads(x) for x in (tmp_path / "audit.log").read_text().splitlines() if x]


# (1) Dans un FICHIER d'unité, `SetCredential=signature:` (valeur vide) est rejeté (« Invalid syntax, ignoring »,
# systemd-analyze verify sur gk1) : pas de repli, LoadCredential d'une clé absente -> 243/CREDENTIALS sur les nœuds.
# systemd-run l'acceptait (D-Bus), d'où un diagnostic trompeur sur gk2. Repli NON vide, reconnu par le code.

def test_setcredential_non_vide_dans_le_fichier_d_unite():
    assert _directive(CYCLE, "SetCredential") == ["signature:absente"]
    assert _directive(CYCLE, "LoadCredential") == ["signature:/etc/secubox/secrets/sites-miroir-signature.key"]


def test_credential_repli_absente_refus_clair(sm, tmp_path, monkeypatch):
    (tmp_path / "cred").mkdir()
    (tmp_path / "cred" / "signature").write_bytes(b"absente")
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", str(tmp_path / "cred"))
    with pytest.raises(sm.Refus, match="clé de signature absente"):
        sm.charger_cle()


# (2) gk6 : nginx y écoute lui-même 443 ; `nginx -t` LIE les ports privilégiés (« bind() to 0.0.0.0:443 failed (13) »
# sous l'unité, réussi avec CAP_NET_BIND_SERVICE). gk1/gk2 : 443 est à HAProxy, nginx -t ne le lie pas.

def test_poser_peut_lier_un_port_privilegie_pour_nginx_t():
    caps = set(_directive(POSER, "CapabilityBoundingSet")[0].split())
    assert caps == {"CAP_DAC_OVERRIDE", "CAP_DAC_READ_SEARCH", "CAP_CHOWN", "CAP_NET_BIND_SERVICE"}
    assert "capability net_bind_service," in (ICI / "apparmor" / "secubox-sites-miroir-poser").read_text()


# (3) gk1 : le journal du vhost est créé par nginx en root:root 0640 : le compte du service (groupe adm) ne le lit
# pas (« statistiques non comptées (PermissionError) »). poser le crée en www-data:adm 0640 avant de recharger.

def test_poser_prepare_le_journal_lisible_par_adm(sm, tmp_path, monkeypatch):
    j = tmp_path / "journal.log"
    vus = []
    monkeypatch.setattr(sm, "JOURNAL", str(j))
    monkeypatch.setattr(sm.os, "chown", lambda p, u, g, **k: vus.append((p, u, g)))
    monkeypatch.setattr(sm, "_ids", lambda: (33, 4))
    sm.preparer_journal()
    assert j.exists() and oct(j.stat().st_mode & 0o777) == "0o640" and vus == [(str(j), 33, 4)]


# Consigne du propriétaire : un nœud déjà lié à gk2 se reconnaît seul pair local du maître.

def test_detection_role_noeud_par_le_maillage_auditee(sm, tmp_path, monkeypatch):
    _r, m, (_k, pub) = _publier_puis_noeud(sm, tmp_path, monkeypatch)
    c = sm.lire_conf()
    assert c["role"] == ""
    r = sm.detecter(c, charger=m.charger, pub_pem=pub, local=lambda _ip: False)
    assert r == "noeud"
    fichier = json.loads((Path(sm.ETAT_DIR) / "role-detecte.json").read_text())
    assert fichier["role"] == "noeud" and fichier["source"].startswith("http://10.10.0.1:8799/")
    assert [a for a in _audit(tmp_path) if a["action"] == "detection" and a["resultat"] == "fait"]
    # Second passage identique : pas de nouvelle ligne d'audit.
    sm.detecter(c, charger=m.charger, pub_pem=pub, local=lambda _ip: False)
    assert len([a for a in _audit(tmp_path) if a["action"] == "detection"]) == 1
    assert sm.role_effectif(c) == ("noeud", "detecte")


def test_detection_refusee_si_signature_inconnue(sm, tmp_path, monkeypatch):
    _r, m, _cle_m = _publier_puis_noeud(sm, tmp_path, monkeypatch)
    _autre, pub_autre = _cle()
    assert sm.detecter(sm.lire_conf(), charger=m.charger, pub_pem=pub_autre, local=lambda _ip: False) == ""
    assert [a for a in _audit(tmp_path) if a["action"] == "detection" and a["resultat"] == "refus"]
    assert sm.role_effectif(sm.lire_conf()) == ("", "aucun")


def test_detection_jamais_sur_le_maitre_lui_meme(sm, tmp_path, monkeypatch):
    _r, m, (_k, pub) = _publier_puis_noeud(sm, tmp_path, monkeypatch)
    assert sm.detecter(sm.lire_conf(), charger=m.charger, pub_pem=pub, local=lambda _ip: True) == ""


def test_role_declare_prioritaire_sur_la_detection(sm, tmp_path, monkeypatch):
    (Path(sm.ETAT_DIR) / "role-detecte.json").write_text(json.dumps({"role": "noeud"}))
    t = tmp_path / "c.toml"
    t.write_text('role = "maitre"\n')
    monkeypatch.setattr(sm, "CONF", str(t))
    c = sm.lire_conf()
    assert sm.role_effectif(c) == ("maitre", "declare")
    appels = []
    monkeypatch.setattr(sm, "detecter", lambda *a, **k: appels.append(1) or "noeud")
    monkeypatch.setattr(sm, "publier", lambda c, **k: {"publie": False})
    assert sm.main(["x", "cycle"]) == 0 and appels == []


def test_fichier_detecte_ne_porte_que_noeud(sm):
    (Path(sm.ETAT_DIR) / "role-detecte.json").write_text(json.dumps({"role": "maitre"}))
    assert sm.role_effectif(sm.lire_conf()) == ("", "aucun")


def test_cle_publique_du_maitre_embarquee_si_rien_n_est_epingle(sm, tmp_path, monkeypatch):
    monkeypatch.setattr(sm, "CLE_EMBARQUEE", str(ICI / "conf" / "maitre-gk2.pub"))
    c = sm.lire_conf()
    c["noeud"]["cle_publique"] = str(tmp_path / "absente.pub")
    assert sm.lire_cle_publique(c).startswith(b"-----BEGIN PUBLIC KEY-----")
    (tmp_path / "epinglee.pub").write_bytes(b"EPINGLEE")
    c["noeud"]["cle_publique"] = str(tmp_path / "epinglee.pub")
    assert sm.lire_cle_publique(c) == b"EPINGLEE"


def test_domaine_deduit_du_nom_d_hote(sm, monkeypatch):
    def rate(*_a, **_k):
        raise OSError("secubox-domaine absent")
    monkeypatch.setattr(sm.subprocess, "run", rate)
    monkeypatch.setattr(sm.socket, "gethostname", lambda: "gk6")
    assert sm.domaine_noeud(sm.lire_conf()) == "gk6.secubox.in"
    monkeypatch.setattr(sm.socket, "gethostname", lambda: "../etc")
    assert sm.domaine_noeud(sm.lire_conf()) == ""


def test_unite_path_relance_poser_quand_le_role_est_detecte():
    p = (ICI / "debian" / "secubox-sites-miroir-poser.path").read_text()
    assert "PathChanged=/var/lib/secubox-sites-miroir/role-detecte.json" in p
    assert "secubox-sites-miroir-poser.path" in (ICI / "debian" / "postinst").read_text()
    assert "secubox-sites-miroir-poser.path" in (ICI / "debian" / "rules").read_text()

