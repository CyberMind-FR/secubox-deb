# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Baux DHCP fixes du LAN : validation, rendu déterministe, contrôleur (verrou, dnsmasq --test, relance, remise, audit),
CLI et gardes de l'API."""
import json
import os
import subprocess
from ipaddress import IPv4Interface
from pathlib import Path

import pytest

from api import baux_fixes as bf
from api import routeur_ctl as rc
from api.routeur_config import ErreurConfig, depuis_dict, en_toml

LAN = IPv4Interface("192.168.42.1/24")
CFG42 = {"adresse": "192.168.42.1/24", "dhcp_debut": "192.168.42.100", "dhcp_fin": "192.168.42.199"}
CONF = "var/lib/secubox-netmodes/dhcp.d/baux-fixes.conf"
TOMLB = "etc/secubox/netmodes/baux-fixes.toml"
AUDIT = "var/log/secubox/audit.log"
DHCP = "secubox-lan-dhcp.service"


# --- modèle --------------------------------------------------------------------------------------------------------------

def test_bail_valide_normalise():
    b = bf.bail_depuis_dict({"mac": "AA:BB:CC:DD:EE:01", "ip": "192.168.42.150", "nom": "imprimante",
                             "note": " bureau "}, LAN)
    assert (b.mac, str(b.ip), b.nom, b.note) == ("aa:bb:cc:dd:ee:01", "192.168.42.150", "imprimante", "bureau")


@pytest.mark.parametrize("d,motif", [
    ({"mac": "aa:bb:cc:dd:ee", "ip": "192.168.42.10"}, "mac"),
    ({"mac": "aa-bb-cc-dd-ee-ff", "ip": "192.168.42.10"}, "mac"),
    ({"mac": "01:00:5e:00:00:01", "ip": "192.168.42.10"}, "multidiffusion"),
    ({"mac": "ff:ff:ff:ff:ff:ff", "ip": "192.168.42.10"}, "multidiffusion"),
    ({"mac": "00:00:00:00:00:00", "ip": "192.168.42.10"}, "refusée"),
    ({"mac": "aa:bb:cc:dd:ee:01", "ip": "192.168.43.10"}, "hors du réseau"),
    ({"mac": "aa:bb:cc:dd:ee:01", "ip": "192.168.42.0"}, "réseau ou de diffusion"),
    ({"mac": "aa:bb:cc:dd:ee:01", "ip": "192.168.42.255"}, "réseau ou de diffusion"),
    ({"mac": "aa:bb:cc:dd:ee:01", "ip": "192.168.42.1"}, "adresse de la box"),
    ({"mac": "aa:bb:cc:dd:ee:01", "ip": "x"}, "IPv4"),
    ({"mac": "aa:bb:cc:dd:ee:01", "ip": "192.168.42.10", "nom": "Imprimante"}, "nom"),
    ({"mac": "aa:bb:cc:dd:ee:01", "ip": "192.168.42.10", "nom": "a" * 64}, "nom"),
    ({"mac": "aa:bb:cc:dd:ee:01", "ip": "192.168.42.10", "nom": "a,b"}, "nom"),
    ({"mac": "aa:bb:cc:dd:ee:01", "ip": "192.168.42.10", "note": "x" * 81}, "note"),
    ({"mac": "aa:bb:cc:dd:ee:01", "ip": "192.168.42.10", "note": "a\nb"}, "note"),
    ({"mac": "aa:bb:cc:dd:ee:01", "ip": "192.168.42.10", "autre": "1"}, "clé inconnue"),
])
def test_bail_refuse(d, motif):
    with pytest.raises(ErreurConfig, match=motif):
        bf.bail_depuis_dict(d, LAN)


def test_ip_dans_la_plage_dynamique_permise():
    assert str(bf.bail_depuis_dict({"mac": "aa:bb:cc:dd:ee:01", "ip": "192.168.42.120"}, LAN).ip) == "192.168.42.120"


def test_liste_doublons_et_plafond():
    a = {"mac": "aa:bb:cc:dd:ee:01", "ip": "192.168.42.10"}
    with pytest.raises(ErreurConfig, match="MAC"):
        bf.liste_depuis([a, {**a, "ip": "192.168.42.11"}], LAN)
    with pytest.raises(ErreurConfig, match="adresse"):
        bf.liste_depuis([a, {**a, "mac": "aa:bb:cc:dd:ee:02"}], LAN)
    trop = [{"mac": f"02:00:00:00:{i // 256:02x}:{i % 256:02x}", "ip": "192.168.42.10"} for i in range(257)]
    with pytest.raises(ErreurConfig, match="256"):
        bf.liste_depuis(trop, IPv4Interface("10.1.0.1/16"))
    grands = [{"mac": f"02:00:00:00:{i // 256:02x}:{i % 256:02x}", "ip": f"10.1.{i // 200}.{i % 200 + 2}"}
              for i in range(256)]
    assert len(bf.liste_depuis(grands, IPv4Interface("10.1.0.1/16"))) == 256


# --- rendu ---------------------------------------------------------------------------------------------------------------

def test_rendu_deterministe_et_trie():
    baux = [bf.bail_depuis_dict(d, LAN) for d in (
        {"mac": "aa:bb:cc:dd:ee:02", "ip": "192.168.42.20"},
        {"mac": "aa:bb:cc:dd:ee:01", "ip": "192.168.42.9", "nom": "nas"})]
    texte = bf.rendre(baux)
    assert texte == bf.rendre(list(reversed(baux)))
    assert texte.splitlines()[2:] == ["dhcp-host=aa:bb:cc:dd:ee:01,192.168.42.9,nas",
                                      "dhcp-host=aa:bb:cc:dd:ee:02,192.168.42.20"]
    assert texte.startswith("# SPDX-License-Identifier")


def test_toml_aller_retour_avec_guillemets(tmp_path):
    b = bf.bail_depuis_dict({"mac": "aa:bb:cc:dd:ee:01", "ip": "192.168.42.9", "note": 'dit "nas" \\ x'}, LAN)
    (tmp_path / "b.toml").write_text(bf.en_toml([b]))
    assert bf.lire_brut(tmp_path / "b.toml") == [b.en_dict()]
    assert bf.lire_brut(tmp_path / "absent.toml") == []


# --- contrôleur ----------------------------------------------------------------------------------------------------------

class Faux:
    def __init__(self):
        self.journal: list[list[str]] = []
        self.actif = True
        self.test_rc = 0
        self.relance_rc = 0

    def __call__(self, argv):
        self.journal.append(list(argv))
        if argv[:3] == ["systemctl", "is-active", "--quiet"]:
            return subprocess.CompletedProcess(argv, 0 if self.actif else 3, "", "")
        if argv[0] == "dnsmasq":
            return subprocess.CompletedProcess(argv, self.test_rc, "", "erreur de syntaxe" if self.test_rc else "")
        if argv[:2] == ["systemctl", "restart"]:
            return subprocess.CompletedProcess(argv, self.relance_rc, "", "")
        raise AssertionError(argv)


@pytest.fixture(autouse=True)
def umask_022():
    ancien = os.umask(0o022)
    yield
    os.umask(ancien)


@pytest.fixture
def racine(tmp_path):
    r = tmp_path / "racine"
    for d in ("run/lock", "var/log/secubox", "etc/secubox/netmodes"):
        (r / d).mkdir(parents=True)
    (r / "var/lib/secubox-netmodes").mkdir(parents=True, mode=0o700)
    (r / "var/lib/secubox-netmodes/lan-dhcp.conf").write_text("port=0\n")
    (r / "etc/secubox/netmodes/routeur.toml").write_text(en_toml(depuis_dict(CFG42)))
    return r


@pytest.fixture
def faux():
    return Faux()


@pytest.fixture
def ctx(racine, faux):
    from datetime import datetime, timezone
    return rc.Contexte(racine=racine, executer=faux, maintenant=lambda: datetime(2026, 12, 12, tzinfo=timezone.utc),
                       attendre=lambda s: None, monotone=lambda: 0.0)


def audits(racine):
    f = racine / AUDIT
    return [json.loads(x)["action"] for x in f.read_text().splitlines()] if f.exists() else []


def test_ajouter_ecrit_teste_relance_audite(ctx, racine, faux):
    e = rc.baux_fixes_agir(ctx, "ajouter", {"mac": "AA:BB:CC:DD:EE:01", "ip": "192.168.42.50", "nom": "nas"}, "alice")
    assert e["baux"][0]["mac"] == "aa:bb:cc:dd:ee:01" and e["baux"][0]["valide"] is True and e["reseau"] == "192.168.42.0/24"
    assert (racine / CONF).read_text().endswith("dhcp-host=aa:bb:cc:dd:ee:01,192.168.42.50,nas\n")
    assert oct((racine / CONF).stat().st_mode & 0o777) == "0o644"
    assert oct((racine / TOMLB).stat().st_mode & 0o777) == "0o640"
    assert any(a[:2] == ["dnsmasq", "--test"] for a in faux.journal)
    assert ["systemctl", "restart", DHCP] in faux.journal
    assert audits(racine) == ["bail-fixe-ajouter"]


def test_identique_jamais_reecrit_ni_relance(ctx, racine, faux):
    rc.baux_fixes_agir(ctx, "ajouter", {"mac": "aa:bb:cc:dd:ee:01", "ip": "192.168.42.50"}, "alice")
    mtime = (racine / CONF).stat().st_mtime_ns
    faux.journal.clear()
    rc.baux_fixes_agir(ctx, "modifier", {"mac": "aa:bb:cc:dd:ee:01", "ip": "192.168.42.50", "note": "nouvelle"}, "alice")
    assert (racine / CONF).stat().st_mtime_ns == mtime
    assert not any(a[:2] == ["systemctl", "restart"] for a in faux.journal)
    assert rc.baux_fixes_etat(ctx)["baux"][0]["note"] == "nouvelle"


def test_modifier_retirer(ctx, racine, faux):
    rc.baux_fixes_agir(ctx, "ajouter", {"mac": "aa:bb:cc:dd:ee:01", "ip": "192.168.42.50"}, "alice")
    rc.baux_fixes_agir(ctx, "modifier", {"mac": "aa:bb:cc:dd:ee:01", "ip": "192.168.42.51"}, "alice")
    assert "192.168.42.51" in (racine / CONF).read_text()
    rc.baux_fixes_agir(ctx, "retirer", {"mac": "aa:bb:cc:dd:ee:01"}, "alice")
    assert "dhcp-host" not in (racine / CONF).read_text() and rc.baux_fixes_etat(ctx)["baux"] == []
    assert audits(racine) == ["bail-fixe-ajouter", "bail-fixe-modifier", "bail-fixe-retirer"]


@pytest.mark.parametrize("op,corps,motif", [
    ("ajouter", {"mac": "aa:bb:cc:dd:ee:01", "ip": "192.168.42.60"}, "déjà fixée"),
    ("ajouter", {"mac": "aa:bb:cc:dd:ee:02", "ip": "192.168.42.50"}, "déjà fixée"),
    ("modifier", {"mac": "aa:bb:cc:dd:ee:09", "ip": "192.168.42.70"}, "aucun bail"),
    ("retirer", {"mac": "aa:bb:cc:dd:ee:09"}, "aucun bail"),
    ("ajouter", {"mac": "aa:bb:cc:dd:ee:02", "ip": "192.168.42.1"}, "box"),
])
def test_refus_audites_sans_commande(ctx, racine, faux, op, corps, motif):
    rc.baux_fixes_agir(ctx, "ajouter", {"mac": "aa:bb:cc:dd:ee:01", "ip": "192.168.42.50"}, "alice")
    faux.journal.clear()
    avant = (racine / CONF).read_bytes()
    with pytest.raises(ErreurConfig, match=motif):
        rc.baux_fixes_agir(ctx, op, corps, "alice")
    assert (racine / CONF).read_bytes() == avant
    assert not any(a[0] == "dnsmasq" or a[:2] == ["systemctl", "restart"] for a in faux.journal)
    assert audits(racine)[-1] == f"bail-fixe-{op}-refus"


def test_sans_mode_routeur_refuse(ctx, racine):
    (racine / "etc/secubox/netmodes/routeur.toml").unlink()
    with pytest.raises(rc.Refus, match="non configuré"):
        rc.baux_fixes_agir(ctx, "ajouter", {"mac": "aa:bb:cc:dd:ee:01", "ip": "192.168.42.50"}, "alice")


def test_dnsmasq_test_ko_remet_tout(ctx, racine, faux):
    rc.baux_fixes_agir(ctx, "ajouter", {"mac": "aa:bb:cc:dd:ee:01", "ip": "192.168.42.50"}, "alice")
    avant = {p: (racine / p).read_bytes() for p in (CONF, TOMLB)}
    faux.test_rc = 1
    faux.journal.clear()
    with pytest.raises(rc.Refus, match="dnsmasq --test"):
        rc.baux_fixes_agir(ctx, "ajouter", {"mac": "aa:bb:cc:dd:ee:02", "ip": "192.168.42.51"}, "alice")
    assert {p: (racine / p).read_bytes() for p in (CONF, TOMLB)} == avant
    assert not any(a[:2] == ["systemctl", "restart"] for a in faux.journal)      # jamais relancé : rien n'a changé
    assert audits(racine)[-1] == "bail-fixe-ajouter-echec"


def test_relance_ko_remet_et_relance_sur_l_ancien(ctx, racine, faux):
    faux.relance_rc = 1
    with pytest.raises(rc.Echec):
        rc.baux_fixes_agir(ctx, "ajouter", {"mac": "aa:bb:cc:dd:ee:01", "ip": "192.168.42.50"}, "alice")
    assert not (racine / CONF).exists() and not (racine / TOMLB).exists()
    assert faux.journal.count(["systemctl", "restart", DHCP]) == 2
    assert audits(racine)[-1] == "bail-fixe-ajouter-echec"


def test_dhcp_arrete_pas_de_relance(ctx, racine, faux):
    faux.actif = False
    rc.baux_fixes_agir(ctx, "ajouter", {"mac": "aa:bb:cc:dd:ee:01", "ip": "192.168.42.50"}, "alice")
    assert not any(a[:2] == ["systemctl", "restart"] for a in faux.journal)


def test_lan_change_bail_garde_mais_non_rendu(ctx, racine, faux):
    rc.baux_fixes_agir(ctx, "ajouter", {"mac": "aa:bb:cc:dd:ee:01", "ip": "192.168.42.50"}, "alice")
    cfg50 = dict(CFG42, adresse="192.168.50.1/24", dhcp_debut="192.168.50.100", dhcp_fin="192.168.50.199")
    (racine / "etc/secubox/netmodes/routeur.toml").write_text(en_toml(depuis_dict(cfg50)))
    rc.baux_fixes_agir(ctx, "ajouter", {"mac": "aa:bb:cc:dd:ee:02", "ip": "192.168.50.50"}, "alice")
    e = rc.baux_fixes_etat(ctx)
    assert [b["valide"] for b in e["baux"]] == [True, False]
    texte = (racine / CONF).read_text()
    assert "192.168.50.50" in texte and "192.168.42.50" not in texte


def test_lien_symbolique_refuse(ctx, racine, tmp_path):
    (racine / "var/lib/secubox-netmodes/dhcp.d").mkdir(mode=0o700)
    (racine / CONF).symlink_to(tmp_path / "ailleurs")
    with pytest.raises(rc.CheminRefuse):
        rc.baux_fixes_agir(ctx, "ajouter", {"mac": "aa:bb:cc:dd:ee:01", "ip": "192.168.42.50"}, "alice")


# --- CLI -----------------------------------------------------------------------------------------------------------------

def _cli():
    import importlib.machinery
    import importlib.util
    chemin = str(Path(__file__).resolve().parents[1] / "sbin/netmodesctl")
    spec = importlib.util.spec_from_loader("netmodesctl_baux", importlib.machinery.SourceFileLoader("netmodesctl_baux", chemin))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.mark.parametrize("argv", [["baux-ajouter"], ["baux-etat", "alice"], ["baux-ajouter", "a b"],
                                  ["baux-vider", "alice"]])
def test_cli_usage(argv, capsys):
    assert _cli().main(argv) == 2


def test_cli_ajouter(ctx, racine, capsys, monkeypatch):
    import io
    cli = _cli()
    monkeypatch.setattr(cli, "_est_root", lambda: True)
    corps = io.BytesIO(json.dumps({"mac": "aa:bb:cc:dd:ee:01", "ip": "192.168.42.50"}).encode())
    assert cli.main(["baux-ajouter", "alice"], ctx=ctx, entree=corps) == 0
    assert json.loads(capsys.readouterr().out)["baux"][0]["ip"] == "192.168.42.50"
    corps = io.BytesIO(json.dumps({"mac": "aa:bb:cc:dd:ee:01", "ip": "192.168.99.50"}).encode())
    assert cli.main(["baux-ajouter", "alice"], ctx=ctx, entree=corps) == 3


def test_chaine_toml_echappe_controles_4785():
    import tomllib
    for s in ['a\nnom = "pirate"', "tab\tret\rnul\x00del\x7f", 'g"u\\i', " é"]:
        assert tomllib.loads("x = " + bf._chaine_toml(s))["x"] == s
    assert "\n" not in bf._chaine_toml("a\nb")
