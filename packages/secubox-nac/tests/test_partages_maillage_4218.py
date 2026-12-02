# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4218 : NAC « distribuer » — un service d'un appareil du LAN ouvert au seul pair du maillage.

Rien n'appelle nft, wg, ip, lpadmin ni cupsctl pour de vrai : le ctl passe par `lancer`, remplacé ici.
"""
import importlib.machinery
import importlib.util
import inspect
import json
from pathlib import Path

import pytest

PKG = Path(__file__).resolve().parents[1]
CTL = PKG / "sbin" / "secubox-nac-partages"
BROTHER = {"nom": "brother", "appareil": "192.168.1.120", "service": "ipp", "pair": "10.10.0.2",
           "port_relais": 16631, "actif": True}


def _partages(tmp_path, monkeypatch):
    monkeypatch.setenv("NAC_PARTAGES_TOML", str(tmp_path / "nac-partages.toml"))
    spec = importlib.util.spec_from_file_location("partages_essai", PKG / "api" / "partages.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


# ── validation ────────────────────────────────────────────────────────────────
@pytest.mark.parametrize("champ,valeur", [
    ("appareil", "8.8.8.8"),          # publique
    ("appareil", "10.10.0.5"),        # dans le maillage
    ("appareil", "127.0.0.1"),
    ("appareil", "192.168.1.120; drop"),
    ("service", "ssh"),   # http/https permis depuis #4239
    ("service", "9100"),
    ("pair", "192.168.1.11"),         # hors maillage
    ("pair", "10.10.0.255"),
    ("port_relais", 631),
    ("port_relais", 80),
    ("port_relais", 17000),
    ("port_relais", True),
    ("nom", "Brother Imprimante"),
    ("nom", "a" * 33),
    ("actif", "oui"),
])
def test_validation_refuse(tmp_path, monkeypatch, champ, valeur):
    P = _partages(tmp_path, monkeypatch)
    with pytest.raises(ValueError):
        P.valider_partage({**BROTHER, champ: valeur})


def test_validation_normalise_et_port_par_defaut(tmp_path, monkeypatch):
    P = _partages(tmp_path, monkeypatch)
    e = {k: v for k, v in BROTHER.items() if k != "port_relais"}
    assert P.valider_partage({**e, "inconnu": "x"}) == BROTHER


def test_doublons_refuses(tmp_path, monkeypatch):
    P = _partages(tmp_path, monkeypatch)
    with pytest.raises(ValueError):
        P.valider([BROTHER, dict(BROTHER)])
    with pytest.raises(ValueError):
        P.valider([BROTHER, {**BROTHER, "nom": "autre"}])         # même port relais actif
    P.valider([BROTHER, {**BROTHER, "nom": "autre", "actif": False}])


# ── double tampon ──────────────────────────────────────────────────────────────
def test_ecriture_double_tampon(tmp_path, monkeypatch):
    P = _partages(tmp_path, monkeypatch)
    toml = tmp_path / "nac-partages.toml"
    P.ecrire([BROTHER])
    assert P.lire() == [BROTHER]
    P.ecrire([{**BROTHER, "actif": False}])
    assert P.lire()[0]["actif"] is False
    assert "actif = true" in (tmp_path / "nac-partages.toml.prev").read_text()
    assert not (tmp_path / "nac-partages.toml.shadow").exists()
    avant = toml.read_text()
    with pytest.raises(ValueError):
        P.ecrire([{**BROTHER, "appareil": "8.8.8.8"}])
    assert toml.read_text() == avant


def test_fichier_absent_ou_invalide(tmp_path, monkeypatch):
    P = _partages(tmp_path, monkeypatch)
    assert P.lire() == []
    (tmp_path / "nac-partages.toml").write_text('[[partage]]\nnom = "x"\nappareil = "1.1.1.1"\n')
    with pytest.raises(ValueError):
        P.lire()


# ── règles nft ─────────────────────────────────────────────────────────────────
def test_rendu_un_seul_port_pair_seul(tmp_path, monkeypatch):
    P = _partages(tmp_path, monkeypatch)
    r = P.rendu_nft([BROTHER])
    assert r.startswith("table inet secubox_nac_partages {")
    assert 'iifname "wg-mesh" ip saddr 10.10.0.2 tcp dport 16631 counter dnat ip to 192.168.1.120:631' in r
    assert "ip saddr 10.10.0.2 ip daddr 192.168.1.120 tcp dport 631 ct status dnat counter masquerade" in r
    assert "ip saddr 10.10.0.2 ip daddr 192.168.1.120 tcp dport 631 ct status dnat accept" in r
    assert 'iifname "wg-mesh" ip daddr 192.168.1.120 counter drop' in r
    for interdit in ("dport 80 ", "dport 9100", "dport 161", "udp", 'iifname != "wg-mesh"', "0.0.0.0/0"):
        assert interdit not in r
    # chaque règle d'ouverture porte le pair : jamais tout le maillage
    for ligne in r.splitlines():
        if "dnat" in ligne or "masquerade" in ligne or "accept" in ligne.split("policy")[0]:
            assert "ip saddr 10.10.0.2" in ligne


def test_rendu_inactif_vide(tmp_path, monkeypatch):
    P = _partages(tmp_path, monkeypatch)
    assert P.rendu_nft([{**BROTHER, "actif": False}]) == ""
    assert P.rendu_nft([]) == ""


# ── ctl : source ──────────────────────────────────────────────────────────────
class Faux:
    def __init__(self, wg="pk\t10.10.0.2/32\npk2\t10.10.0.5/32\n", nft_c=0):
        self.appels, self.wg, self.nft_c = [], wg, nft_c

    def __call__(self, cmd, entree=None):
        self.appels.append(cmd)
        out, rc = "", 0
        if cmd[:2] == ["wg", "show"]:
            out = self.wg
        elif cmd[:2] == ["nft", "-c"]:
            rc = self.nft_c
        elif cmd[:3] == ["ip", "-4", "route"]:
            out = "default via 192.168.1.254 dev eth0 proto dhcp\n"
        elif cmd[:3] == ["ip", "-4", "-o"]:
            out = "2: eth0    inet 192.168.1.11/24 brd 192.168.1.255 scope global eth0\n"
        elif cmd[:4] == ["nft", "list", "chain", "inet"]:
            rc = 0 if cmd[4] == "filter" else 1
        elif cmd[:3] == ["nft", "-a", "list"]:
            out = ('chain input {\n  iifname "eth0" ip saddr 192.168.1.0/24 tcp dport 631 accept '
                   'comment "secubox-nac-cups" # handle 42\n}\n')
        return type("R", (), {"returncode": rc, "stdout": out, "stderr": ""})()


def _ctl(tmp_path, monkeypatch, faux):
    monkeypatch.setenv("NAC_PARTAGES_ESSAI", "1")
    monkeypatch.setenv("NAC_PARTAGES_TOML", str(tmp_path / "nac-partages.toml"))
    for k, n in (("NFT", "partages.nft"), ("ETAT", "etat.json"), ("AUDIT", "audit.log"),
                 ("FILES", "files.json"), ("CUPS_NFT", "cups.nft"), ("ETAT_RENVOIS", "renvois.json")):
        monkeypatch.setenv(f"NAC_PARTAGES_{k}", str(tmp_path / n))
    monkeypatch.setenv("NAC_PARTAGES_API", str(PKG / "api" / "partages.py"))
    loader = importlib.machinery.SourceFileLoader("ctl_partages_essai", str(CTL))
    spec = importlib.util.spec_from_loader("ctl_partages_essai", loader)
    m = importlib.util.module_from_spec(spec)
    loader.exec_module(m)
    monkeypatch.setattr(m, "lancer", faux)
    monkeypatch.setattr(m.shutil, "which", lambda c: "/usr/sbin/" + c)
    return m


def _audit(tmp_path):
    f = tmp_path / "audit.log"
    return [json.loads(x)["evenement"] for x in f.read_text().splitlines()] if f.exists() else []


def test_appliquer_ouvre_puis_ferme_avec_audit(tmp_path, monkeypatch):
    faux = Faux()
    ctl = _ctl(tmp_path, monkeypatch, faux)
    ctl.P.ecrire([BROTHER])
    assert ctl.main(["appliquer"]) == 0
    regles = (tmp_path / "partages.nft").read_text()
    assert "dnat ip to 192.168.1.120:631" in regles and "delete table inet secubox_nac_partages" in regles
    assert ["nft", "-f", str(tmp_path / "partages.nft")] in faux.appels
    assert _audit(tmp_path) == ["nac_partage_ouvert"]
    assert ctl.main(["appliquer"]) == 0                        # rien de neuf : aucun audit en plus
    assert _audit(tmp_path) == ["nac_partage_ouvert"]
    ctl.P.ecrire([{**BROTHER, "actif": False}])
    assert ctl.main(["appliquer"]) == 0
    assert not (tmp_path / "partages.nft").exists()
    assert ["nft", "delete", "table", "inet", "secubox_nac_partages"] in faux.appels
    assert _audit(tmp_path) == ["nac_partage_ouvert", "nac_partage_ferme"]


def test_pair_absent_du_maillage_non_ouvert(tmp_path, monkeypatch):
    ctl = _ctl(tmp_path, monkeypatch, Faux(wg="pk\t10.10.0.5/32\n"))
    ctl.P.ecrire([BROTHER])
    assert ctl.main(["appliquer"]) == 0
    assert not (tmp_path / "partages.nft").exists()
    assert _audit(tmp_path) == ["nac_partage_pair_absent"]


def test_toml_invalide_ou_nft_refuse_rien_ne_change(tmp_path, monkeypatch):
    ctl = _ctl(tmp_path, monkeypatch, Faux(nft_c=1))
    ctl.P.ecrire([BROTHER])
    (tmp_path / "partages.nft").write_text("ancien\n")
    with pytest.raises(SystemExit):
        ctl.main(["appliquer"])
    assert (tmp_path / "partages.nft").read_text() == "ancien\n"
    (tmp_path / "nac-partages.toml").write_text("pas du toml [[[")
    with pytest.raises(SystemExit):
        ctl.main(["appliquer"])
    assert _audit(tmp_path) == ["nac_partages_nft_refuse", "nac_partages_refuse"]


# ── ctl : pair ────────────────────────────────────────────────────────────────
def test_file_poser_lpadmin_et_lan_seul(tmp_path, monkeypatch):
    faux = Faux(wg="pk\t10.10.0.0/24\n")
    ctl = _ctl(tmp_path, monkeypatch, faux)
    assert ctl.main(["file-poser", "brother", "10.10.0.1", "16631"]) == 0
    assert ["lpadmin", "-p", "brother", "-E", "-v", "ipp://10.10.0.1:16631/ipp/print", "-m", "everywhere",
            "-o", "printer-is-shared=true"] in faux.appels
    assert ["cupsctl", "--share-printers", "--no-remote-admin", "--no-remote-any"] in faux.appels
    regle = 'iifname "eth0" ip saddr 192.168.1.0/24 tcp dport 631 accept comment "secubox-nac-cups"'
    assert (tmp_path / "cups.nft").read_text().splitlines()[1] == "add rule inet filter input " + regle
    assert ["nft", "add", "rule", "inet", "filter", "input", *regle.split()] in faux.appels
    assert json.loads((tmp_path / "files.json").read_text()) == ["brother"]
    assert _audit(tmp_path) == ["nac_file_partagee_posee"]


@pytest.mark.parametrize("args", [
    ["brother", "192.168.1.120", "16631"],     # source hors maillage
    ["brother", "10.10.0.1", "631"],           # port hors plage relais
    ["Brother!", "10.10.0.1", "16631"],
    ["brother", "10.10.0.1", "16631", "--lan", "wg-mesh"],
])
def test_file_poser_refuse(tmp_path, monkeypatch, args):
    faux = Faux(wg="pk\t10.10.0.0/24\n")
    ctl = _ctl(tmp_path, monkeypatch, faux)
    with pytest.raises(SystemExit):
        ctl.main(["file-poser", *args])
    assert not any(c[0] == "lpadmin" for c in faux.appels)


def test_file_poser_sans_cups_message_clair(tmp_path, monkeypatch, capsys):
    ctl = _ctl(tmp_path, monkeypatch, Faux(wg="pk\t10.10.0.0/24\n"))
    monkeypatch.setattr(ctl.shutil, "which", lambda c: None)
    with pytest.raises(SystemExit):
        ctl.main(["file-poser", "brother", "10.10.0.1", "16631"])
    assert "apt-get install cups cups-filters avahi-daemon" in capsys.readouterr().err


def test_file_retirer_derniere_referme(tmp_path, monkeypatch):
    faux = Faux(wg="pk\t10.10.0.0/24\n")
    ctl = _ctl(tmp_path, monkeypatch, faux)
    ctl.main(["file-poser", "brother", "10.10.0.1", "16631"])
    assert ctl.main(["file-retirer", "brother"]) == 0
    assert ["lpadmin", "-x", "brother"] in faux.appels
    assert ["nft", "delete", "rule", "inet", "filter", "input", "handle", "42"] in faux.appels
    assert ["cupsctl", "--no-share-printers"] in faux.appels
    assert not (tmp_path / "cups.nft").exists()


def test_ctl_refuse_hors_root_sans_essai(tmp_path, monkeypatch):
    ctl = _ctl(tmp_path, monkeypatch, Faux())
    monkeypatch.setattr(ctl, "ESSAI", False)
    if ctl.os.getuid() != 0:
        with pytest.raises(SystemExit):
            ctl.main(["etat"])


# ── API ───────────────────────────────────────────────────────────────────────
def test_routes_partages_gardees_par_require_jwt():
    from fastapi import Depends
    from secubox_core.auth import require_jwt
    import api.main as main
    for nom in ("partages_liste", "partages_poser", "partages_retirer"):
        default = inspect.signature(getattr(main, nom)).parameters["user"].default
        assert isinstance(default, type(Depends(require_jwt))) and default.dependency is require_jwt, nom
    src = (PKG / "api" / "main.py").read_text()
    assert '@router.get("/partages")' in src and '@router.post("/partages")' in src
    assert '@router.post("/partages/retirer")' in src


def test_api_pose_et_retire(tmp_path, monkeypatch):
    import api.main as main
    P = _partages(tmp_path, monkeypatch)
    monkeypatch.setattr(main, "_partages", P)
    monkeypatch.setattr(main, "PARTAGES_APPLIQUES", tmp_path / "etat.json")
    monkeypatch.setattr(main, "_record_event", lambda *a, **k: None)
    user = {"sub": "admin"}
    main.partages_poser(main.PartageRequest(nom="brother", appareil="192.168.1.120", pair="10.10.0.2", actif=True), user)
    (tmp_path / "etat.json").write_text(json.dumps([BROTHER]))
    assert main.partages_liste(user)["partages"] == [{**BROTHER, "ouvert": True}]
    from fastapi import HTTPException
    with pytest.raises(HTTPException) as e:
        main.partages_poser(main.PartageRequest(nom="x", appareil="8.8.8.8", pair="10.10.0.2"), user)
    assert e.value.status_code == 400
    main.partages_retirer(main.PartageNom(nom="brother"), user)
    assert P.lire() == []


# --- #4239 : interface web d'un appareil du LAN (FreedomBox en DMZ chez le client) -------------------------------

DMZ = {"nom": "dmz", "appareil": "192.168.1.24", "service": "https", "pair": "10.10.0.1", "actif": True}


def test_services_web_declares_4239(tmp_path, monkeypatch):
    P = _partages(tmp_path, monkeypatch)
    assert P.SERVICES == {"ipp": 631, "http": 80, "https": 443}
    for service, port, relais in (("https", 443, 16443), ("http", 80, 16080)):
        p = P.valider_partage({**DMZ, "service": service})
        assert p["service"] == service and p["port_relais"] == relais   # défaut : 16000 + port du service
        nft = P.rendu_nft([p])
        assert f"iifname \"wg-mesh\" ip saddr 10.10.0.1 tcp dport {relais} counter dnat ip to 192.168.1.24:{port}" in nft
        assert f"ip saddr 10.10.0.1 ip daddr 192.168.1.24 tcp dport {port} ct status dnat counter masquerade" in nft
        assert 'iifname "wg-mesh" ip daddr 192.168.1.24 counter drop' in nft


def test_services_hors_liste_toujours_refuses_4239(tmp_path, monkeypatch):
    P = _partages(tmp_path, monkeypatch)
    for service in ("ssh", "9100", "snmp", "HTTPS2", ""):
        with pytest.raises(ValueError):
            P.valider_partage({**DMZ, "service": service})


def test_ecriture_relue_https_4239(tmp_path, monkeypatch):
    P = _partages(tmp_path, monkeypatch)
    assert P.ecrire([DMZ, BROTHER]) == P.lire()
    assert {p["service"] for p in P.lire()} == {"https", "ipp"}


def test_page_propose_services_web_4239():
    page = (PKG / "www" / "nac" / "index.html").read_text()
    for v in ("'ipp'", "'https'", "'http'"):
        assert v in page


# --- #4239 : renvoi inverse, port d'arrivée côté LAN -> WAF d'un pair du maillage ---------------------------------

RENVOI = {"nom": "dmz-waf", "port_entree": 8443, "pair": "10.10.0.8", "port_pair": 443, "actif": True}


@pytest.mark.parametrize("cle,valeur", [("port_entree", 8085), ("port_entree", 443), ("port_entree", 22),
                                        ("port_entree", 9000), ("port_entree", True), ("port_pair", 22),
                                        ("port_pair", 1023), ("port_pair", 65536), ("port_pair", "8443"),
                                        ("port_pair", True),
                                        ("port_pair", 8085), ("pair", "192.168.1.1"), ("nom", "A B"),
                                        ("actif", "oui")])
def test_renvoi_refuse_4239(tmp_path, monkeypatch, cle, valeur):
    P = _partages(tmp_path, monkeypatch)
    with pytest.raises(ValueError):
        P.valider_renvoi({**RENVOI, cle: valeur})


def test_renvoi_rendu_nft_4239(tmp_path, monkeypatch):
    P = _partages(tmp_path, monkeypatch)
    assert P.rendu_nft([], [{**RENVOI, "actif": False}]) == ""
    nft = P.rendu_nft([], [RENVOI])
    assert ('iifname != "wg-mesh" fib daddr type local tcp dport 8443 counter dnat ip to 10.10.0.8:443'
            in nft)
    assert 'oifname "wg-mesh" ip daddr 10.10.0.8 tcp dport 443 ct status dnat counter masquerade' in nft
    assert 'oifname "wg-mesh" ip daddr 10.10.0.8 tcp dport 443 ct status dnat accept' in nft


def test_api_partages_garde_les_renvois_4239(tmp_path, monkeypatch):
    P = _partages(tmp_path, monkeypatch)
    P.ecrire([], renvois=[RENVOI])
    P.ecrire([DMZ])                       # écriture de l'API (renvois=None) : renvois conservés
    assert P.lire_renvois() == [RENVOI] and P.lire()[0]["nom"] == "dmz"
    with pytest.raises(ValueError):
        P.ecrire([], renvois=[RENVOI, {**RENVOI, "nom": "autre"}])   # même port d'entrée actif


def test_ctl_poc_gk7_4239(tmp_path, monkeypatch):
    faux = Faux(wg="pk\t10.10.0.8/32\n")
    ctl = _ctl(tmp_path, monkeypatch, faux)
    assert ctl.main(["partage-poser", "dmz", "192.168.1.24", "https", "10.10.0.8"]) == 0
    assert ctl.main(["renvoi-poser", "dmz-waf", "8443", "10.10.0.8"]) == 0
    regles = (tmp_path / "partages.nft").read_text()
    assert "tcp dport 16443 counter dnat ip to 192.168.1.24:443" in regles
    assert "tcp dport 8443 counter dnat ip to 10.10.0.8:443" in regles
    assert _audit(tmp_path) == ["nac_partage_declare", "nac_partage_ouvert",
                                "nac_renvoi_declare", "nac_renvoi_ouvert"]
    with pytest.raises(SystemExit):
        ctl.main(["renvoi-poser", "dmz", "8080", "10.10.0.8"])     # nom déjà pris par un partage
    assert ctl.main(["retirer", "dmz-waf"]) == 0
    assert "8443" not in (tmp_path / "partages.nft").read_text()
    assert _audit(tmp_path)[-2:] == ["nac_partage_renvoi_retire", "nac_renvoi_ferme"]
    assert ctl.main(["retirer", "dmz"]) == 0
    assert not (tmp_path / "partages.nft").exists()


@pytest.mark.parametrize("port", [80, 443, 1024, 8443, 65535])
def test_renvoi_vers_entree_maillee_4246(tmp_path, monkeypatch, port):
    """#4246 : le renvoi peut viser l'entrée maillée dédiée du pair (frontal HAProxy sans administration)."""
    P = _partages(tmp_path, monkeypatch)
    r = P.valider_renvoi({**RENVOI, "port_pair": port})
    assert r["port_pair"] == port
    nft = P.rendu_nft([], [r])
    assert f"tcp dport 8443 counter dnat ip to 10.10.0.8:{port}" in nft
    assert f'oifname "wg-mesh" ip daddr 10.10.0.8 tcp dport {port}' in nft
