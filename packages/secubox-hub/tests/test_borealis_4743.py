# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Thème alternatif Borealis (#4743) : feuille, contraste des jetons, bascule dans sidebar.js, défaut par box."""
import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

RACINE = Path(__file__).resolve().parents[1]
SHARED = RACINE / "www" / "shared"
CSS = (SHARED / "borealis.css").read_text(encoding="utf-8")
JS = (SHARED / "sidebar.js").read_text(encoding="utf-8")


def _theme_box():
    spec = importlib.util.spec_from_file_location("theme_box", RACINE / "api" / "theme_box.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def _lum(h):
    h = h.lstrip("#")
    c = [int(h[i:i + 2], 16) / 255 for i in (0, 2, 4)]
    c = [x / 12.92 if x <= 0.03928 else ((x + 0.055) / 1.055) ** 2.4 for x in c]
    return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]


def _contraste(a, b):
    la, lb = sorted((_lum(a), _lum(b)), reverse=True)
    return (la + 0.05) / (lb + 0.05)


def _jeton(nom):
    m = re.search(r"--" + nom + r":\s*(#[0-9a-fA-F]{6})", CSS)
    assert m, nom
    return m.group(1)


def test_entete_spdx():
    assert "SPDX-License-Identifier: LicenseRef-CMSD-1.0" in CSS


@pytest.mark.parametrize("nom", ["texte", "doux", "faible", "cyan", "bleu", "vert", "rouge", "orange", "violet", "jaune"])
def test_contraste_aa_sur_blanc_et_fond(nom):
    c = _jeton(nom)
    assert _contraste(c, "#ffffff") >= 4.5, nom
    assert _contraste(c, _jeton("fond")) >= 4.5, nom


def _parties(sel):
    """Découpe une liste de sélecteurs aux virgules de premier niveau (pas celles de :is(), :not())."""
    parts, prof, cur = [], 0, ""
    for ch in sel:
        prof += (ch == "(") - (ch == ")")
        if ch == "," and prof == 0:
            parts.append(cur)
            cur = ""
        else:
            cur += ch
    return parts + [cur]


def test_portee_pages_aurora_seulement():
    # chaque règle hors :root/sélecteur d'option vise html[data-theme="borealis"]
    sans_commentaires = re.sub(r"/\*.*?\*/", "", CSS, flags=re.S)
    for sel in re.findall(r"([^{}]+)\{[^{}]*\}", sans_commentaires):
        for part in _parties(sel):
            part = part.strip()
            if part.startswith(".sbx-theme"):
                continue
            assert part.startswith('html[data-theme="borealis"]'), part


def test_sidebar_bascule():
    assert "'sbx_theme'" in JS and "'sbx_theme_box'" in JS
    assert "/shared/borealis.css" in JS
    assert "/api/v1/hub/public/theme" in JS
    assert "setAttribute('data-theme', 'borealis')" in JS
    assert "choisirTheme" in JS and 'id="sbx-theme"' in JS
    assert "addEventListener('storage'" in JS


def test_sidebar_syntaxe():
    node = subprocess.run(["node", "--check", str(SHARED / "sidebar.js")], capture_output=True)
    assert node.returncode == 0, node.stderr


def test_defaut_aurora_sans_fichier(tmp_path):
    tb = _theme_box()
    assert tb.lire_defaut(tmp_path / "absent.toml") == "aurora"
    (tmp_path / "x.toml").write_text('[webui]\ntheme_defaut = "rose"\n')
    assert tb.lire_defaut(tmp_path / "x.toml") == "aurora"
    (tmp_path / "y.toml").write_text("pas du toml [[[")
    assert tb.lire_defaut(tmp_path / "y.toml") == "aurora"


def test_ecriture_auditee_et_retour_arriere(tmp_path, monkeypatch):
    tb = _theme_box()
    audit = tmp_path / "audit.log"
    monkeypatch.setenv("SECUBOX_AUDIT_LOG", str(audit))
    conf = tmp_path / "webui.toml"
    r = tb.ecrire_defaut("borealis", auteur="admin", chemin=conf)
    assert r == {"theme_defaut": "borealis", "avant": "aurora"}
    assert tb.lire_defaut(conf) == "borealis"
    tb.ecrire_defaut("aurora", auteur="admin", chemin=conf)
    assert tb.lire_defaut(conf.with_name("webui.toml.prev")) == "borealis"
    lignes = [json.loads(x) for x in audit.read_text().splitlines()]
    assert [x["apres"] for x in lignes] == ["borealis", "aurora"]
    assert all(x["evenement"] == "webui_theme_defaut" and x["auteur"] == "admin" for x in lignes)
    assert sorted(x.name for x in tmp_path.iterdir()) == ["audit.log", "webui.toml", "webui.toml.prev"]   # aucun tampon laissé


def test_theme_inconnu_refuse(tmp_path):
    tb = _theme_box()
    with pytest.raises(ValueError):
        tb.ecrire_defaut("rose", auteur="admin", chemin=tmp_path / "w.toml")
    assert not (tmp_path / "w.toml").exists()


def test_cli(tmp_path):
    env = {"SECUBOX_WEBUI_TOML": str(tmp_path / "w.toml"), "SECUBOX_AUDIT_LOG": str(tmp_path / "a.log"),
           "SECUBOX_HUB_API": str(RACINE / "api"), "PATH": "/usr/bin:/bin"}
    cli = str(RACINE / "sbin" / "secubox-theme-defaut")
    assert subprocess.run([sys.executable, cli], env=env, capture_output=True, text=True).stdout.strip() == "aurora"
    assert subprocess.run([sys.executable, cli, "borealis"], env=env).returncode == 0
    assert subprocess.run([sys.executable, cli], env=env, capture_output=True, text=True).stdout.strip() == "borealis"
    assert subprocess.run([sys.executable, cli, "rose"], env=env, capture_output=True).returncode == 2


def test_routes_declarees():
    src = (RACINE / "api" / "main.py").read_text(encoding="utf-8")
    assert '@public_router.get("/theme")' in src
    m = re.search(r'@router\.post\("/theme_defaut"\)\ndef set_theme_defaut\([^)]*\)', src)
    assert m and "require_jwt" in m.group(0)


def test_installe_par_le_paquet():
    assert "sbin/secubox-theme-defaut" in (RACINE / "debian" / "rules").read_text()


def test_lien_sur_le_reglage_refuse_cible_intacte(tmp_path, monkeypatch):
    """Relecture #4745 : la CLI tourne en root dans /etc/secubox, inscriptible par le compte du service."""
    tb = _theme_box()
    monkeypatch.setenv("SECUBOX_AUDIT_LOG", str(tmp_path / "audit.log"))
    cible = tmp_path / "secret"
    cible.write_text("NE PAS TOUCHER")
    conf = tmp_path / "webui.toml"
    conf.symlink_to(cible)
    assert tb.lire_defaut(conf) == "aurora"            # lecture : lien non suivi
    with pytest.raises(OSError):
        tb.ecrire_defaut("borealis", auteur="admin", chemin=conf)
    assert cible.read_text() == "NE PAS TOUCHER"
    assert conf.is_symlink()
    assert not conf.with_name("webui.toml.prev").exists()
    assert not (tmp_path / "audit.log").exists()       # refus avant toute décision


def test_ancien_tampon_et_prev_pieges_ignores(tmp_path, monkeypatch):
    tb = _theme_box()
    monkeypatch.setenv("SECUBOX_AUDIT_LOG", str(tmp_path / "audit.log"))
    cible = tmp_path / "secret"
    cible.write_text("NE PAS TOUCHER")
    conf = tmp_path / "webui.toml"
    conf.write_text('[webui]\ntheme_defaut = "aurora"\n')
    (tmp_path / "webui.toml.tampon").symlink_to(cible)     # ancien nom de tampon fixe
    (tmp_path / "webui.toml.prev").symlink_to(cible)       # .prev piégé : remplacé, jamais suivi
    tb.ecrire_defaut("borealis", auteur="admin", chemin=conf)
    assert cible.read_text() == "NE PAS TOUCHER"
    assert tb.lire_defaut(conf) == "borealis"
    prev = conf.with_name("webui.toml.prev")
    assert not prev.is_symlink() and tb.lire_defaut(prev) == "aurora"
    assert oct(conf.stat().st_mode & 0o777) == "0o644"


def test_audit_impossible_pas_de_bascule(tmp_path, monkeypatch):
    tb = _theme_box()
    monkeypatch.setenv("SECUBOX_AUDIT_LOG", str(tmp_path / "absent" / "audit.log"))
    conf = tmp_path / "webui.toml"
    conf.write_text('[webui]\ntheme_defaut = "aurora"\n')
    with pytest.raises(OSError):
        tb.ecrire_defaut("borealis", auteur="admin", chemin=conf)
    assert tb.lire_defaut(conf) == "aurora"


def _client(monkeypatch, tmp_path):
    from fastapi.testclient import TestClient
    from api import main as hub
    monkeypatch.setenv("SECUBOX_WEBUI_TOML", str(tmp_path / "webui.toml"))
    monkeypatch.setenv("SECUBOX_AUDIT_LOG", str(tmp_path / "audit.log"))
    return hub, TestClient(hub.app)


def test_route_publique_sans_session(tmp_path, monkeypatch):
    _, c = _client(monkeypatch, tmp_path)
    r = c.get("/api/v1/hub/public/theme")
    assert r.status_code == 200 and r.json()["theme_defaut"] == "aurora"


def test_route_post_sans_jeton_refusee(tmp_path, monkeypatch):
    _, c = _client(monkeypatch, tmp_path)
    assert c.post("/api/v1/hub/theme_defaut", json={"theme": "borealis"}).status_code in (401, 403)
    assert not (tmp_path / "webui.toml").exists()


def test_route_post_admin(tmp_path, monkeypatch):
    hub, c = _client(monkeypatch, tmp_path)
    from secubox_core.auth import require_jwt
    hub.app.dependency_overrides[require_jwt] = lambda: {"sub": "admin"}
    try:
        assert c.post("/api/v1/hub/theme_defaut", json={"theme": "rose"}).status_code == 422
        r = c.post("/api/v1/hub/theme_defaut", json={"theme": "borealis"})
        assert r.status_code == 200 and r.json()["theme_defaut"] == "borealis"
        assert c.get("/api/v1/hub/public/theme").json()["theme_defaut"] == "borealis"
        assert json.loads((tmp_path / "audit.log").read_text().splitlines()[-1])["auteur"] == "admin"
    finally:
        hub.app.dependency_overrides.clear()
