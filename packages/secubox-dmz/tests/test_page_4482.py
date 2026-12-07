# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4482 : page de suivi de la DMZ — relevé lecture seule, double tampon du réglage, retour arrière, installation
inerte (aucun réglage créé, aucune application relancée), API gardée, page Aurora sans donnée inventée."""
import importlib.util
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

import pytest

PKG = Path(__file__).resolve().parents[1]
CTL = PKG / "sbin" / "secubox-dmzctl"
MODELE = PKG / "conf" / "dmz-redirections.toml"
PAGE = PKG / "www" / "dmz" / "index.html"

hors_root = pytest.mark.skipif(os.geteuid() == 0, reason="la racine substituée n'est honorée que hors root")


def _racine(tmp_path, actif=True, conf=True):
    (tmp_path / "etc/secubox").mkdir(parents=True)
    if conf:
        texte = MODELE.read_text(encoding="utf-8").replace("\nactif = false", f"\nactif = {str(actif).lower()}", 1)
        (tmp_path / "etc/secubox/dmz-redirections.toml").write_text(texte, encoding="utf-8")
    return tmp_path


def _ctl(racine, *args, entree=None, **env_sup):
    env = dict(os.environ, SBX_DMZ_ESSAI=str(racine), SBX_DMZ_CMD=str(racine / "cmd.log"), **env_sup)
    return subprocess.run([sys.executable, "-I", str(CTL), *args], env=env, capture_output=True, text=True,
                          timeout=60, input=entree)


def _cmds(racine):
    f = racine / "cmd.log"
    return [json.loads(x) for x in f.read_text().splitlines()] if f.exists() else []


def _audit(racine):
    f = racine / "var/log/secubox/audit.log"
    return [json.loads(x) for x in f.read_text().splitlines()] if f.exists() else []


# ───────────── relevé : lecture seule ─────────────

@hors_root
def test_releve_sans_reglage_inerte(tmp_path):
    """Box sans DMZ (gk2) : relevé vide et propre, aucune commande qui pose quoi que ce soit."""
    racine = _racine(tmp_path, conf=False)
    p = _ctl(racine, "releve")
    assert p.returncode == 0, p.stderr
    d = json.loads(p.stdout)
    assert d["reglage_present"] is False and d["redirections"] == [] and d["erreur"] == ""
    assert d["sondes"] == {} and d["nft"]["present"] is False
    assert all(c[0] == "nft" and c[1:3] == ["-j", "list"] for c in _cmds(racine))
    assert not (racine / "etc/secubox/dmz-redirections.toml").exists()


@hors_root
def test_releve_compteurs_menaces_sans_adresse(tmp_path):
    racine = _racine(tmp_path)
    nft = {"nftables": [
        {"set": {"name": "bans4", "elem": ["198.51.100.7"]}}, {"set": {"name": "observes4"}},
        {"rule": {"chain": "prerouting", "comment": "dmz:courrier-lgm2", "expr": [{"counter": {"packets": 43, "bytes": 1}}]}},
        {"rule": {"chain": "postrouting", "comment": "dmz:courrier-lgm2", "expr": [{"counter": {"packets": 26, "bytes": 1}}]}}]}
    (racine / "var/log/secubox/waf").mkdir(parents=True)
    maint = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime())
    lignes = [{"timestamp": maint, "client_ip": "198.51.100.9", "host": "lgm.kerma.eu", "action": "banned", "category": "x"},
              {"timestamp": maint, "client_ip": "198.51.100.8", "host": "ssh", "action": "detect", "tool": "authwatch"},
              {"timestamp": maint, "client_ip": "198.51.100.8", "host": "autre.example", "action": "detect"},
              {"timestamp": "2020-01-01T00:00:00+00:00", "host": "lgm.kerma.eu", "action": "banned"}]
    (racine / "var/log/secubox/waf/waf-threats.log").write_text("\n".join(json.dumps(x) for x in lignes) + "\nillisible\n")
    p = _ctl(racine, "releve", SBX_DMZ_SORTIE_NFT=json.dumps(nft), SBX_DMZ_JOIGNABLE="1")
    assert p.returncode == 0, p.stderr
    d = json.loads(p.stdout)
    assert d["nft"]["regles"]["prerouting|dmz:courrier-lgm2"]["paquets"] == 43
    assert d["nft"]["ensembles"] == {"bans4": 1, "observes4": 0}
    assert d["menaces"]["waf"]["actions"] == {"banned": 1} and d["menaces"]["authwatch"]["actions"] == {"detect": 1}
    assert d["sondes"]["courrier-lgm2"] == {"25": True, "465": True, "993": True, "995": True, "4190": True}
    assert "198.51.100.9" not in p.stdout and "198.51.100.8" not in p.stdout  # jamais l'adresse d'un client
    # Lecture seule : ni écriture de règle, ni HAProxy, ni dig.
    assert not any(c[0] in ("haproxyctl", "dig", "postconf", "certbot") or c[:2] == ["nft", "-f"] for c in _cmds(racine))


# ───────────── appliquer : inactif sans rien posé = aucun geste ─────────────

@hors_root
def test_appliquer_inactif_jamais_pose_ne_regenere_rien(tmp_path):
    racine = _racine(tmp_path, actif=False)
    p = _ctl(racine, "appliquer")
    assert p.returncode == 0, p.stderr
    assert _cmds(racine) == []
    assert not (racine / "etc/haproxy/hotes-dmz.lst").exists()


# ───────────── modifier : double tampon, validation, retour arrière ─────────────

@hors_root
def test_couper_puis_revenir(tmp_path):
    racine = _racine(tmp_path)
    conf = racine / "etc/secubox/dmz-redirections.toml"
    avant = conf.read_text()
    p = _ctl(racine, "modifier", "admin", entree=json.dumps({"geste": "couper", "id": "courrier-lgm2"}))
    assert p.returncode == 0, p.stderr
    apres = conf.read_text()
    assert apres != avant and "# JAMAIS bannis" in apres          # commentaires gardés
    bloc = apres.split('id = "courrier-lgm2"')[1]
    assert "actif = false" in bloc and "actif = true" not in bloc
    assert len(list((racine / "var/lib/secubox-dmz/precedents").glob("*.toml"))) == 1
    assert not (racine / "var/lib/secubox-dmz/ombre.toml").exists()
    a = _audit(racine)[-1]
    assert a["evenement"] == "dmz_modifie" and a["acteur"] == "admin" and a["geste"] == "couper"
    p = _ctl(racine, "revenir", "admin")
    assert p.returncode == 0, p.stderr
    assert conf.read_text() == avant
    assert _audit(racine)[-1]["evenement"] == "dmz_retour"


@hors_root
def test_mode_et_ajout_arrive_coupe(tmp_path):
    racine = _racine(tmp_path)
    conf = racine / "etc/secubox/dmz-redirections.toml"
    assert _ctl(racine, "modifier", "admin", entree='{"geste": "mode", "mode": "protection"}').returncode == 0
    assert 'mode = "protection"' in conf.read_text()
    g = {"geste": "ajouter", "id": "ssh-nas", "type": "dnat", "destination": "10.6.2.50", "ports": [2222],
         "description": 'NAS "maison"\nx'}
    p = _ctl(racine, "modifier", "admin", entree=json.dumps(g))
    assert p.returncode == 0, p.stderr
    sys.path.insert(0, str(PKG))
    os.environ["SBX_DMZ_ESSAI"] = str(racine)
    spec = importlib.util.spec_from_loader("dmzctl_page", importlib.machinery.SourceFileLoader("dmzctl_page", str(CTL)))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    r = m.charger_reglage()
    nouvelle = [x for x in r["redirections"] if x["id"] == "ssh-nas"][0]
    assert nouvelle["actif"] is False and nouvelle["ports"] == [2222] and nouvelle["description"] == 'NAS "maison" x'


@hors_root
@pytest.mark.parametrize("geste", [
    {"geste": "ajouter", "id": "x", "type": "dnat", "destination": "8.8.8.8", "ports": [2222]},      # destination publique
    {"geste": "ajouter", "id": "y", "type": "dnat", "destination": "10.6.2.9", "ports": [22]},       # port réservé
    {"geste": "ajouter", "id": "z", "type": "dnat", "destination": "10.6.2.9", "ports": [25]},       # port déjà pris
    {"geste": "ajouter", "id": "web-8080", "type": "dnat", "destination": "10.6.2.9", "ports": [2223]},  # id en double
    {"geste": "ajouter", "id": "w", "type": "web", "destination": "10.6.2.9"},
    {"geste": "couper", "id": "absente"},
    {"geste": "mode", "mode": "tout"},
    {"geste": "effacer"},
])
def test_geste_refuse_ne_touche_pas_au_reglage(tmp_path, geste):
    racine = _racine(tmp_path)
    conf = racine / "etc/secubox/dmz-redirections.toml"
    avant = conf.read_text()
    p = _ctl(racine, "modifier", "admin", entree=json.dumps(geste))
    assert p.returncode == 1
    assert conf.read_text() == avant
    assert not (racine / "var/lib/secubox-dmz/ombre.toml").exists()
    assert _audit(racine)[-1]["evenement"] == "dmz_refus"


@hors_root
def test_modifier_sans_reglage_ou_acteur_invalide(tmp_path):
    racine = _racine(tmp_path, conf=False)
    p = _ctl(racine, "modifier", "admin", entree='{"geste": "mode", "mode": "protection"}')
    assert p.returncode == 1 and not (racine / "etc/secubox/dmz-redirections.toml").exists()
    racine2 = _racine(tmp_path / "b")
    assert _ctl(racine2, "modifier", "a b", entree="{}").returncode == 1
    assert _ctl(racine2, "revenir", "admin").returncode == 1        # aucune version gardée


# ───────────── API ─────────────

def _api():
    spec = importlib.util.spec_from_file_location("dmz_api", PKG / "api" / "main.py")
    m = importlib.util.module_from_spec(spec)
    sys.modules["dmz_api"] = m          # pydantic résout les annotations différées par le module
    spec.loader.exec_module(m)
    return m


def test_api_gardes_et_series(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    from secubox_core.auth import require_jwt, require_lecture
    main = _api()
    routes = {(tuple(r.methods), r.path): r for r in main.app.routes if hasattr(r, "methods")}
    gardes = {r.path: {d.call for d in r.dependant.dependencies} for r in routes.values()}
    assert require_jwt in gardes["/modifier"] and require_jwt in gardes["/revenir"]
    assert require_lecture in gardes["/releve"]
    monkeypatch.setenv("SBX_DMZ_SANS_FOND", "1")
    monkeypatch.setattr(main, "ETAT", tmp_path)
    t = int(time.time())
    hist = [{"t": t - 3000, "conn": {"c": 10}, "coupes": 1, "bans": 2},
            {"t": t - 2700, "conn": {"c": 15}, "coupes": 3, "bans": 4},
            {"t": t - 60, "conn": {"c": 2}, "coupes": 3, "bans": 1}]      # remise à zéro du compteur
    (tmp_path / "historique.json").write_text(json.dumps(hist))
    releve = {"ts": "2026-12-06T10:00:00+00:00", "reglage_present": True, "redirections": [
        {"id": "c", "type": "dnat", "destination": "10.6.2.41", "ports": [25], "actif": True}],
        "menaces": {"waf": {"heures": [0] * 24, "actions": {}}, "evenements": [{"x": 1}]}, "audit": [{"acteur": "a"}]}
    (tmp_path / "releve.json").write_text(json.dumps(releve))
    main.app.dependency_overrides[require_lecture] = lambda: {"sub": None, "tableau_de_bord": True}
    try:
        c = TestClient(main.app)
        j = c.get("/releve").json()
        assert j["restreint"] is True and "destination" not in json.dumps(j["releve"])
        assert "audit" not in j["releve"] and "evenements" not in json.dumps(j["releve"])
        s = j["series"]
        # Même heure : 15-10 = 5, puis compteur remis à zéro (2 < 15) : 2 → 7. Heure non mesurée : None, jamais 0.
        assert s["connexions_dnat"][-1] == 7 and s["connexions_dnat"][0] is None
        assert s["coupes"][-1] == 2 and s["bans"][-1] == 1
    finally:
        main.app.dependency_overrides.clear()


def test_api_geste_valide_avant_sudo(monkeypatch):
    from fastapi.testclient import TestClient
    from secubox_core.auth import require_jwt
    main = _api()
    appels = []
    monkeypatch.setattr(main, "_ctl", lambda *a, **k: appels.append((a, k)) or subprocess.CompletedProcess(a, 0, "{}", ""))
    main.app.dependency_overrides[require_jwt] = lambda: {"sub": "admin"}
    try:
        c = TestClient(main.app)
        assert c.post("/modifier", json={"geste": "couper", "id": "A B"}).status_code == 422
        assert c.post("/modifier", json={"geste": "ajouter", "id": "x", "type": "web", "destination": "10.0.0.1"}).status_code == 422
        assert c.post("/modifier", json={"geste": "ajouter", "id": "x", "type": "dnat", "destination": "10.0.0.1"}).status_code == 400
        assert appels == []
        r = c.post("/modifier", json={"geste": "couper", "id": "courrier-lgm2"})
        assert r.status_code == 200
        (verbe, acteur), k = appels[0][0], appels[0][1]
        assert verbe == "modifier" and acteur == "admin" and json.loads(k["entree"]) == {"geste": "couper", "id": "courrier-lgm2"}
    finally:
        main.app.dependency_overrides.clear()


# ───────────── paquet : installation inerte, sudoers étroit, unité ─────────────

def test_postinst_ne_cree_ni_n_applique_rien():
    s = (PKG / "debian" / "postinst").read_text()
    code = "\n".join(ligne for ligne in s.splitlines() if not ligne.strip().startswith("#"))
    assert "dmz-redirections.toml" not in code
    assert "secubox-dmz-appliquer.service" not in code and "secubox-dmz-domaines.service" not in code
    assert "secubox-dmzctl" not in code


def test_sudoers_argv_exacts():
    s = (PKG / "sudoers.d" / "secubox-dmz").read_text()
    regle = [ligne for ligne in s.splitlines() if ligne and not ligne.startswith("#")]
    assert regle == ["secubox-dmz ALL=(root) NOPASSWD: /usr/sbin/secubox-dmzctl releve, "
                     "/usr/sbin/secubox-dmzctl modifier *, /usr/sbin/secubox-dmzctl revenir *, "
                     "/usr/sbin/secubox-dmzctl reexaminer * *"]


def test_unite_api_dediee_et_exception_documentee():
    u = "\n".join(ligne for ligne in (PKG / "systemd" / "secubox-dmz-api.service").read_text().splitlines()
                  if not ligne.startswith("#"))
    assert "User=secubox-dmz" in u and "AppArmorProfile=secubox-dmz-api" in u and "UMask=0027" in u
    assert "--uds /run/secubox/dmz.sock" in u and "ExecStartPre=+/bin/rm -f /run/secubox/dmz.sock" in u
    assert "chmod 660 /run/secubox/dmz.sock" in u and "NoNewPrivileges=no" in u
    for interdit in ("LockPersonality", "RestrictSUIDSGID", "ProtectKernelTunables", "SystemCallFilter",
                     "RestrictAddressFamilies", "RuntimeDirectory="):
        assert interdit not in u
    regles = Path(__file__).resolve().parents[3] / ".claude" / "RULES-CODE.md"
    if regles.exists():
        assert "secubox-dmz-api.service" in regles.read_text(encoding="utf-8")
    a = (PKG / "apparmor" / "secubox-dmz-api").read_text()
    assert "deny /etc/secubox/secrets/** rwklx" in a and "/usr/bin/sudo Ux" in a
    assert "/var/log/secubox/audit.log" not in a          # l'API n'écrit pas l'audit : le ctl le fait


# ───────────── page ─────────────

def test_page_aurora_statique():
    p = PAGE.read_text(encoding="utf-8")
    assert "SPDX-License-Identifier: LicenseRef-CMSD-1.0" in p
    assert "sbxVue" in p and "demo" in p and "/api/v1/dmz/" in p
    # Seul script externe admis : le mécanisme commun de traduction, même origine (bêta 3, #4495).
    assert re.findall(r"<script[^>]+src=\"([^\"]+)\"", p) == ["/shared/i18n.js"]
    for interdit in ("confirm(", "alert(", "prompt(", "lorem", "innerHTML"):
        assert interdit not in p
    assert "'modifier'" in p and "revenir" in p and "method:'POST'" in p
    # Démonstration : seulement des adresses de documentation.
    demo = p.split("function demo()")[1].split("function charger()")[0]
    for ip in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", demo):
        assert ip.startswith(("192.0.2.", "198.51.100.", "203.0.113.")), ip
    assert "Aucune redirection déclarée" in p
    menu = json.loads((PKG / "menu.d" / "470-dmz.json").read_text())
    assert menu["path"] == "/dmz/" and menu["category"] == "wall"
