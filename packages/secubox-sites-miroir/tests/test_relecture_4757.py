# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4757, relecture de sécurité de la PR #4758 : unité poser, lien courant sous nginx, garde disque du maître, UMask,
anti-retour de série, points mineurs."""
from __future__ import annotations

import json
import os
import re
import shutil
import socket
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from test_sites_miroir_4757 import Maitre, _audit, _cle, _conf, _publier_puis_noeud, _sources

ICI = Path(__file__).resolve().parent.parent
DEPOT = ICI.parent.parent
POSER = (ICI / "debian" / "secubox-sites-miroir-poser.service").read_text()
CYCLE = (ICI / "debian" / "secubox-sites-miroir.service").read_text()


def _directive(unite: str, cle: str) -> list:
    return [m.group(1).strip() for m in re.finditer(rf"^{cle}=(.*)$", unite, re.M)]


# (1) Unité poser : exception écrite, durcissement, profil AppArmor propre.

def test_poser_exception_ecrite_dans_rules_code():
    regles = (DEPOT / ".claude" / "RULES-CODE.md").read_text()
    lignes = [x for x in regles.splitlines() if "secubox-sites-miroir-poser.service" in x]
    assert len(lignes) == 1 and "test_relecture_4757.py" in lignes[0] and lignes[0].startswith("| § 10")


def test_poser_durci():
    assert _directive(POSER, "PrivateDevices") == ["yes"]
    assert _directive(POSER, "SystemCallArchitectures") == ["native"]
    # AF_INET/AF_INET6 : nginx -t crée un socket par `listen` (constaté sur gk2, test_gk2_4757.py) ; aucun trafic IP.
    assert set(_directive(POSER, "RestrictAddressFamilies")[0].split()) == {"AF_UNIX", "AF_INET", "AF_INET6"}
    assert _directive(POSER, "IPAddressDeny") == ["any"]
    caps = _directive(POSER, "CapabilityBoundingSet")
    assert caps and set(caps[0].split()) <= {"CAP_DAC_OVERRIDE", "CAP_DAC_READ_SEARCH", "CAP_CHOWN", "CAP_NET_BIND_SERVICE"}
    assert _directive(POSER, "AppArmorProfile") == ["-secubox-sites-miroir-poser"]
    profil = (ICI / "apparmor" / "secubox-sites-miroir-poser").read_text()
    assert "profile secubox-sites-miroir-poser" in profil and "/var/log/secubox/audit.log w," in profil
    assert "deny /etc/secubox/secrets/** rwklx," in profil


# (2) ReadWritePaths nommés un par un.

def test_poser_readwritepaths_nommes():
    chemins = " ".join(_directive(POSER, "ReadWritePaths")).split()
    assert chemins, "ReadWritePaths absent"
    for interdit in ("/var/lib", "/run", "/etc/nginx", "/etc/secubox/waf", "-/etc/secubox/noeud"):
        assert interdit not in chemins
    # Journaux et pid de nginx : nginx -t les ouvre tous (constaté sur gk2, test_gk2_4757.py).
    assert set(chemins) == {"/etc/nginx/conf.d", "/etc/nginx/secubox-mesh.d", "/var/lib/nginx",
                            "-/var/log/nginx", "-/run/nginx.pid", "-/var/log/secubox/audit.log"}


def test_poser_ne_lance_pas_secubox_noeud_dans_son_bac_a_sable():
    src = (ICI / "sbin" / "secubox-sites-miroir").read_text()
    assert '["secubox-noeud", "appliquer"]' not in src
    assert '"start", "--no-block", "secubox-noeud.service"' in src


# (3) Lien courant : nginx ne suit pas un lien vers un fichier d'un autre propriétaire.

def test_vhost_porte_disable_symlinks(sm):
    v = sm.rendre_vhost("gk1.secubox.in", True)
    n = v.count("server {")
    assert n == 3 and v.count(f"disable_symlinks if_not_owner from={sm.ETAT_DIR};") == n


def _port_libre() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


@pytest.mark.skipif(not shutil.which("nginx"), reason="nginx absent")
def test_nginx_reel_refuse_courant_vers_un_autre_proprietaire(sm, tmp_path):
    etat = Path(sm.ETAT_DIR)
    v = etat / "versions" / ("1-" + "a" * 64) / "noeud"
    v.mkdir(parents=True)
    (v / "index.html").write_text("BON")
    os.symlink("versions/1-" + "a" * 64, etat / "courant")
    port = _port_libre()
    texte = sm.rendre_vhost("t.example.org", False).replace("listen 9080;", f"listen 127.0.0.1:{port};")
    texte = texte.replace(sm.JOURNAL, str(tmp_path / "acces.log"))
    pre = tmp_path / "ngx"
    (pre / "logs").mkdir(parents=True)
    conf = pre / "nginx.conf"
    conf.write_text("daemon off; pid %s/nginx.pid; error_log %s/logs/err.log;\nevents {}\nhttp {\n"
                    "client_body_temp_path %s/b; proxy_temp_path %s/p; fastcgi_temp_path %s/f; uwsgi_temp_path %s/u;"
                    " scgi_temp_path %s/s;\n%s\n}\n" % ((pre,) * 7 + (texte,)))
    pr = subprocess.Popen(["nginx", "-p", str(pre), "-c", str(conf)], stderr=subprocess.PIPE)
    try:
        url = f"http://127.0.0.1:{port}/"
        for _ in range(100):
            try:
                with urllib.request.urlopen(urllib.request.Request(url, headers={"Host": "t.example.org"})) as r:
                    corps = r.read()
                break
            except urllib.error.HTTPError:
                raise
            except OSError:
                time.sleep(0.05)
        else:
            pytest.fail(f"nginx muet : {pr.stderr.read1(4000) if pr.poll() is not None else ''}")
        assert corps == b"BON"
        # Un lien posé par le compte du service vers un fichier d'un autre propriétaire (root) : jamais servi.
        # `courant` est contrôlé par la même règle (composants vérifiés depuis l'état, propriétaire du lien = cible).
        if os.stat("/etc/hostname").st_uid == os.getuid():
            pytest.skip("test lancé par le propriétaire de /etc/hostname")
        os.symlink("/etc/hostname", v / "fuite")
        with pytest.raises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(urllib.request.Request(url + "_noeud/fuite", headers={"Host": "t.example.org"}))
        assert e.value.code == 403
    finally:
        pr.terminate()
        pr.wait(10)


# (4) Garde disque du maître et plafond total, refus audités.

def test_maitre_refuse_au_dela_du_plafond_total(sm, tmp_path, monkeypatch):
    racines = _sources(tmp_path)
    monkeypatch.setattr(sm, "TOTAL_MAX", 10)
    k, _ = _cle()
    with pytest.raises(sm.Refus, match="plafond"):
        sm.publier(_conf(sm, tmp_path, racines), cle=k)
    assert any(a["action"] == "publier" and a["resultat"] == "refus" for a in _audit(tmp_path))
    assert not list((Path(sm.ETAT_DIR) / "publie" / "objets").glob("*"))


def test_maitre_refuse_sans_espace_disque(sm, tmp_path, monkeypatch):
    racines = _sources(tmp_path)
    monkeypatch.setattr(sm, "espace_libre", lambda _c: 1024)
    k, _ = _cle()
    with pytest.raises(sm.Refus, match="espace disque"):
        sm.publier(_conf(sm, tmp_path, racines), cle=k)
    assert any(a["action"] == "publier" and a["resultat"] == "refus" for a in _audit(tmp_path))
    assert not list((Path(sm.ETAT_DIR) / "publie" / "objets").glob("*"))


# (5) UMask 0027 et groupe www-data ; aucun fichier rendu lisible par tous.

def test_cycle_umask_0027_groupe_www_data():
    assert _directive(CYCLE, "UMask") == ["0027"]
    assert _directive(CYCLE, "Group") == ["www-data"]
    assert _directive(CYCLE, "StateDirectoryMode") == ["0750"]
    assert set(_directive(CYCLE, "SupplementaryGroups")[0].split()) == {"secubox", "adm"}
    src = (ICI / "sbin" / "secubox-sites-miroir").read_text()
    assert "0o644" not in src and "0o755" not in src


# (6) Anti-retour de série : serie_max à part, jamais baissée par revenir.

def test_serie_max_persistee_et_jamais_baissee(sm, tmp_path, monkeypatch):
    k, pub = _cle()
    racines = _sources(tmp_path, "v0")
    for i in range(1, 4):
        for site in racines:
            (Path(racines[site]) / "index.html").write_text(f"<p>{site} v{i}</p>")
        monkeypatch.setattr(sm, "ETAT_DIR", str(tmp_path / "maitre"))
        os.makedirs(sm.ETAT_DIR, exist_ok=True)
        sm.publier(_conf(sm, tmp_path, racines), cle=k)
        m = Maitre(sm, tmp_path)
        monkeypatch.setattr(sm, "ETAT_DIR", str(tmp_path / "noeud"))
        os.makedirs(sm.ETAT_DIR, exist_ok=True)
        assert sm.tirer(sm.lire_conf(), charger=m.charger, pub_pem=pub)["tire"]
    smax = sm.lire_serie_max()
    assert smax == json.loads((m.dir / "charge.json").read_text())["serie"]
    assert sm.revenir() == 0 and sm.lire_serie_max() == smax
    assert sm.reprendre() == 0
    # Un manifeste valide, signé, mais de série inférieure à serie_max : refusé même si `etat.json` a été perdu.
    os.unlink(Path(sm.ETAT_DIR) / "etat.json")
    charge = json.loads((m.dir / "charge.json").read_text())
    charge["serie"] = smax - 1
    m.altere["manifeste.json"] = sm.signer(k, charge)
    res = sm.tirer(sm.lire_conf(), charger=m.charger, pub_pem=pub)
    assert not res["tire"] and "serie_max" in res["motif"]
    # Ordre explicite : accepté, audité, serie_max inchangée.
    res = sm.tirer(sm.lire_conf(), charger=m.charger, pub_pem=pub, accepter_serie=smax - 1)
    assert res["tire"] and sm.lire_serie_max() == smax
    assert any(a["action"] == "bascule" and a.get("serie_forcee") for a in _audit(tmp_path))


# Mineurs.

def test_nom_de_version_sur_le_hachage_complet(sm):
    assert sm.RE_VERSION.fullmatch("12-" + "f" * 64) and not sm.RE_VERSION.fullmatch("12-" + "f" * 12)


def test_etat_ecrit_juste_apres_la_bascule_et_objets_sans_rehacher(sm, tmp_path, monkeypatch):
    _r, m, (_k, pub) = _publier_puis_noeud(sm, tmp_path, monkeypatch)

    def elaguer_casse(*_a, **_k):
        raise OSError("élagage en panne")
    monkeypatch.setattr(sm, "elaguer", elaguer_casse)
    with pytest.raises(OSError):
        sm.tirer(sm.lire_conf(), charger=m.charger, pub_pem=pub)
    assert sm.lire_etat()["version"] == sm.version_courante()
    assert "sha256_fichier(os.path.join(d, x))[0]" not in (ICI / "sbin" / "secubox-sites-miroir").read_text()


def test_ecriture_atomique_par_mkstemp():
    src = (ICI / "sbin" / "secubox-sites-miroir").read_text()
    assert "tempfile.mkstemp(" in src and ".{os.getpid()}.tmp" not in src


def test_reseau_maillage_coherent_avec_ipaddressallow(sm, tmp_path, monkeypatch):
    autorise = _directive(CYCLE, "IPAddressAllow")
    assert autorise == ["10.10.0.0/24"]
    t = tmp_path / "c.toml"
    t.write_text('[noeud]\nreseau_maillage = "192.168.1.0/24"\nsource = "http://192.168.1.200:8799/x"\n')
    monkeypatch.setattr(sm, "CONF", str(t))
    with pytest.raises(ValueError, match="IPAddressAllow"):
        sm.lire_conf()


def test_echec_du_rechargement_nginx_audite(sm, tmp_path, monkeypatch):
    monkeypatch.setattr(sm, "VHOST", str(tmp_path / "v.conf"))
    monkeypatch.setattr(sm, "MAILLE", str(tmp_path / "m.conf"))
    monkeypatch.setattr(sm, "domaine_noeud", lambda _c: "gk1.secubox.in")

    def faux_run(cmd, **_k):
        if cmd[:2] == ["systemctl", "reload"]:
            raise subprocess.CalledProcessError(1, cmd)
        return subprocess.CompletedProcess(cmd, 0, "", "")
    monkeypatch.setattr(sm.subprocess, "run", faux_run)
    c = sm.lire_conf()
    c["role"] = "noeud"
    assert sm.cmd_poser(c) == 1
    assert any(a["action"] == "poser" and a["resultat"] == "echec" and "reload" in a["motif"] for a in _audit(tmp_path))
