# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#3489 — veille automatique du kiosque, désactivée par défaut : gel sous le dé, puis écran éteint et arrêt, réveil à l'entrée.

Logique pure (horloge et gestes injectés), réglages, absence de décodage d'entrée, commande `veille` du script, paquet."""
import importlib.machinery
import importlib.util
import json
import os
import re
import subprocess
from pathlib import Path

PAQUET = Path(__file__).resolve().parents[1]
SCRIPT = PAQUET / "sbin" / "secubox-kiosk-veille"
SETUP = PAQUET / "sbin" / "secubox-kiosk-setup"


def charge():
    chargeur = importlib.machinery.SourceFileLoader("kiosk_veille_3489", str(SCRIPT))
    spec = importlib.util.spec_from_loader("kiosk_veille_3489", chargeur)
    m = importlib.util.module_from_spec(spec)
    chargeur.exec_module(m)
    return m


V = charge()
R = {"actif": True, "ecran_min": 5, "arret_min": 30}


class Horloge:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


class Gestes:
    def __init__(self):
        self.faits = []

    def __getattr__(self, nom):
        if nom in ("ecran_eteint", "ecran_allume", "geler", "degeler", "arreter", "demarrer"):
            return lambda: self.faits.append(nom)
        if nom == "journal":
            return lambda ev, detail: self.faits.append("journal:" + ev)
        raise AttributeError(nom)


def automate():
    h, g = Horloge(), Gestes()
    return V.Automate(g, h), h, g


# ── Transitions ───────────────────────────────────────────────────────────
def test_4_min_rien_5_min_gel_sans_ecran_eteint():
    a, h, g = automate()
    h.t += 4 * 60
    assert a.tour(R, True, True) == "eveil" and g.faits == []
    h.t += 60
    assert a.tour(R, True, True) == "veille"
    assert g.faits == ["geler", "journal:veille_gel"]          # le dé reste à l'écran : écran PAS éteint


def test_30_min_ecran_eteint_puis_arret():
    a, h, g = automate()
    h.t += 5 * 60
    a.tour(R, True, True)
    g.faits.clear()
    h.t += 24 * 60
    assert a.tour(R, True, True) == "veille" and g.faits == []
    h.t += 60
    assert a.tour(R, True, True) == "arret"
    assert g.faits == ["degeler", "ecran_eteint", "arreter", "journal:arret"]


def test_saut_direct_a_30_min_gele_puis_arrete_dans_le_meme_tour():
    a, h, g = automate()
    h.t += 31 * 60
    assert a.tour(R, True, True) == "arret"
    assert g.faits[:2] == ["geler", "journal:veille_gel"] and "arreter" in g.faits


def test_activite_pendant_le_gel_degele():
    a, h, g = automate()
    h.t += 5 * 60
    a.tour(R, True, True)
    g.faits.clear()
    h.t += 10
    a.activite()
    h.t += 1
    assert a.tour(R, True, True) == "eveil"
    assert g.faits == ["degeler", "journal:reveil"]


def test_activite_apres_arret_rallume_et_relance():
    a, h, g = automate()
    h.t += 31 * 60
    a.tour(R, True, True)
    g.faits.clear()
    h.t += 600
    a.activite()
    h.t += 1
    assert a.tour(R, True, False) == "eveil"
    assert g.faits == ["ecran_allume", "demarrer", "journal:reveil_relance"]
    # puis un nouveau cycle complet repart de zéro
    g.faits.clear()
    h.t += 4 * 60
    assert a.tour(R, True, True) == "eveil" and g.faits == []


def test_veille_desactivee_ou_kiosque_absent_ne_fait_rien():
    for reglages, marqueur, active in ((None, True, True), ({**R, "actif": False}, True, True), (R, False, True), (R, True, False)):
        a, h, g = automate()
        h.t += 60 * 60
        assert a.tour(reglages, marqueur, active) == "eveil" and g.faits == []


def test_desactiver_pendant_la_veille_rend_le_kiosque():
    a, h, g = automate()
    h.t += 5 * 60
    a.tour(R, True, True)
    g.faits.clear()
    assert a.tour(None, True, True) == "eveil" and g.faits == ["degeler", "journal:reveil"]
    a, h, g = automate()
    h.t += 31 * 60
    a.tour(R, True, True)
    g.faits.clear()
    assert a.tour({**R, "actif": False}, True, False) == "eveil" and "demarrer" in g.faits
    a, h, g = automate()
    h.t += 31 * 60
    a.tour(R, True, True)
    g.faits.clear()
    a.tour(R, False, False)                                    # kiosque désactivé : écran rallumé, pas de relance
    assert "demarrer" not in g.faits and "ecran_allume" in g.faits


# ── Réglages ──────────────────────────────────────────────────────────────
def test_toml_absent_ou_invalide_inactif(tmp_path):
    assert V.lire_reglages(tmp_path / "absent.toml") is None
    f = tmp_path / "k.toml"
    for corps in ("[veille\nactif=true", "[veille]\nactif = \"oui\"\n", "[veille]\nactif = true\necran_min = 30\narret_min = 5\n",
                  "[veille]\nactif = true\necran_min = 0\narret_min = 5\n", "[veille]\nactif = true\necran_min = 5\narret_min = 1441\n",
                  "[veille]\nactif = true\necran_min = true\narret_min = 30\n", "[veille]\nactif = true\necran_min = 5.0\narret_min = 30\n"):
        f.write_text(corps)
        r = V.lire_reglages(f)
        assert r is None or r["actif"] is False, corps
    f.write_text("[veille]\nactif = true\necran_min = 1\narret_min = 1440\n")
    assert V.lire_reglages(f) == {"actif": True, "ecran_min": 1, "arret_min": 1440}


def test_toml_livre_desactive():
    import tomllib
    d = tomllib.loads((PAQUET / "etc" / "kiosk.toml").read_text())
    assert d["veille"] == {"actif": False, "ecran_min": 5, "arret_min": 30}
    assert V.valider(d["veille"])["actif"] is False


# ── Aucune touche lue ─────────────────────────────────────────────────────
def test_aucun_decodage_ni_journal_des_entrees():
    src = SCRIPT.read_text()
    code = "\n".join(ligne for ligne in src.splitlines() if not ligne.lstrip().startswith("#"))
    assert not re.search(r"^\s*(import|from)\s+(struct|evdev|ctypes|array)\b", code, re.M)
    assert "unpack" not in code and "input_event" not in code and "EV_KEY" not in code
    # les octets lus ne sont jamais rangés dans une variable
    lectures = re.findall(r"^(.*)os\.read\(", code, re.M)
    assert lectures and all("=" not in ligne for ligne in lectures)


def test_entrees_activite_detectee_octets_jetes(tmp_path):
    lecteur, ecrivain = os.pipe()
    (tmp_path / "event0").touch()
    e = V.Entrees(tmp_path)
    e.rescanner()
    assert len(e.fds) == 1
    os.close(e.fds.pop(str(tmp_path / "event0")))
    os.set_blocking(lecteur, False)
    e.fds["faux"] = lecteur
    assert e.attendre(0.01) is False
    os.write(ecrivain, b"\x01\x02secret")
    assert e.attendre(1) is True
    assert e.attendre(0.01) is False                        # file vidée
    (tmp_path / "event0").unlink()
    e.fds.pop("faux")
    e.rescanner()
    assert e.fds == {}
    os.close(lecteur)
    os.close(ecrivain)


def test_audit_une_ligne_json_en_ajout(tmp_path):
    a = tmp_path / "audit.log"
    a.write_text("ancien\n")
    V.ecrire_audit("veille_gel", "x", a)
    lignes = a.read_text().splitlines()
    assert lignes[0] == "ancien" and json.loads(lignes[1])["evenement"] == "veille_gel"


# ── Commande secubox-kiosk-setup veille ───────────────────────────────────
def _setup(tmp_path, *args):
    bin_ = tmp_path / "bin"
    bin_.mkdir(exist_ok=True)
    (bin_ / "systemctl").write_text(f"#!/bin/sh\necho \"$*\" >> {tmp_path}/systemctl.log\n")
    (bin_ / "systemctl").chmod(0o755)
    env = dict(os.environ, PATH=f"{bin_}:{os.environ['PATH']}", SECUBOX_KIOSK_TOML=str(tmp_path / "etc" / "kiosk.toml"),
               SECUBOX_AUDIT_LOG=str(tmp_path / "audit.log"), SECUBOX_KIOSK_VEILLE_ETAT=str(tmp_path / "etat.json"))
    return subprocess.run(["bash", str(SETUP), *args], env=env, capture_output=True, text=True, timeout=30)


def test_setup_veille_double_tampon_et_service(tmp_path):
    r = _setup(tmp_path, "veille", "statut")
    assert r.returncode == 0 and "actif=false ecran_min=5 arret_min=30" in r.stdout
    r = _setup(tmp_path, "veille", "on", "--ecran", "7", "--arret", "40")
    assert r.returncode == 0, r.stderr
    toml = tmp_path / "etc" / "kiosk.toml"
    assert "actif = true" in toml.read_text() and "ecran_min = 7" in toml.read_text()
    assert "enable --now secubox-kiosk-veille.service" in (tmp_path / "systemctl.log").read_text()
    r = _setup(tmp_path, "veille", "off")
    assert r.returncode == 0
    assert "actif = true" in (tmp_path / "etc" / "kiosk.toml.precedent").read_text()
    assert "actif = false" in toml.read_text() and "ecran_min = 7" in toml.read_text()
    assert "disable --now secubox-kiosk-veille.service" in (tmp_path / "systemctl.log").read_text()
    assert len((tmp_path / "audit.log").read_text().splitlines()) == 2
    assert not list((tmp_path / "etc").glob(".kiosk.toml.*"))


def test_setup_veille_bornes_refusees_sans_toucher_au_fichier(tmp_path):
    for args in (("--ecran", "30", "--arret", "5"), ("--ecran", "0", "--arret", "5"), ("--arret", "1441"), ("--ecran", "a")):
        r = _setup(tmp_path, "veille", "on", *args)
        assert r.returncode != 0, args
    assert not (tmp_path / "etc" / "kiosk.toml").exists()


def test_instance_root_motif_strict(tmp_path):
    assert _setup(tmp_path, "veille-instance", "veille-on-5-30").returncode == 0
    for i in ("veille-on-5", "veille-on-5-30;x", "veille-x", "veille-on--1-30"):
        assert _setup(tmp_path, "veille-instance", i).returncode != 0, i
    u = (PAQUET / "systemd" / "secubox-kiosk-setup@.service").read_text()
    assert 'veille-*) exec /usr/sbin/secubox-kiosk-setup veille-instance "%i"' in u


# ── Paquet ────────────────────────────────────────────────────────────────
def test_unite_durcie():
    u = (PAQUET / "systemd" / "secubox-kiosk-veille.service").read_text()
    for d in ("ProtectSystem=strict", "NoNewPrivileges=yes", "IPAddressDeny=any", "DevicePolicy=closed", "DeviceAllow=char-input r",
              "RestrictAddressFamilies=AF_UNIX", "ExecStart=/usr/sbin/secubox-kiosk-veille"):
        assert d in u, d
    rw = re.search(r"^ReadWritePaths=(.*)$", u, re.M).group(1).split()
    assert sorted(rw) == ["-/run/secubox", "-/var/log/secubox"]
    assert "SPDX-License-Identifier: LicenseRef-CMSD-1.0" in u


def test_postinst_n_active_que_si_actif_et_n_ecrase_pas():
    p = (PAQUET / "debian" / "postinst").read_text()
    assert "[ ! -e /etc/secubox/kiosk.toml ]" in p
    assert re.search(r'= "true" \]; then\s+systemctl enable --now secubox-kiosk-veille.service', p)
    rules = (PAQUET / "debian" / "rules").read_text()
    assert "--no-enable --no-start" in rules and "secubox-kiosk-veille" in rules


def test_prerm_sans_disable_sur_upgrade():
    p = (PAQUET / "debian" / "prerm").read_text()
    assert subprocess.run(["sh", "-n", str(PAQUET / "debian" / "prerm")]).returncode == 0
    bloc_disable = re.search(r'if \[ "\$1" = "remove" \]; then\s+systemctl disable secubox-kiosk-veille.service', p)
    assert bloc_disable
    assert p.count("systemctl disable") == 1
    assert "upgrade" in p and "systemctl stop secubox-kiosk-veille.service" in p


def test_script_executable_et_spdx():
    assert SCRIPT.stat().st_mode & 0o111
    assert "SPDX-License-Identifier: LicenseRef-CMSD-1.0" in SCRIPT.read_text()
    assert subprocess.run(["bash", "-n", str(SETUP)]).returncode == 0
