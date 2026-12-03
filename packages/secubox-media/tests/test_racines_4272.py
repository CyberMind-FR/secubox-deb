# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Racines personnalisées et zones interdites (#4272).

Ce qui doit tenir : /data/lxc, /data/secubox, /data/secubox-backups et tout
magasin de clés restent hors d'atteinte — ni parcourables, ni déclarables, ni
servis s'ils réapparaissent dans le fichier ; l'écriture du fichier passe par
une ombre validée, garde une copie .prev et laisse une ligne d'audit.
"""
import json
import os
import subprocess
from pathlib import Path

import pytest

PKG = Path(__file__).resolve().parents[1]
CTL = PKG / "sbin" / "mediactl"
SMBCTL = PKG / "composants" / "smb" / "sbin" / "smbctl"
PAQUET = """# entête
PeerTube    | /data/peertube           | ro
Musique     | /data/music              | rw
"""


@pytest.fixture
def env(tmp_path):
    data = tmp_path / "data"
    for d in ("lxc/web/rootfs/etc", "secubox/podcaster", "secubox-backups", "SHARE/films",
              "photos/2025", "cles/.ssh", "compta", "vide", "backups", "config-vault", "mailserver", "lib", "var"):
        (data / d).mkdir(parents=True)
    (data / "SHARE" / "films" / "a.mkv").write_text("x")
    (tmp_path / "ailleurs").mkdir()
    os.symlink(tmp_path / "ailleurs", data / "lien")
    roots = tmp_path / "media.roots"
    roots.write_text(PAQUET + "SHARE | %s/SHARE | rw\n" % data)
    deny = tmp_path / "interdits.conf"
    deny.write_text("%s/compta | données comptables\n" % data)
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(tmp_path),
        "SECUBOX_MEDIA_DATA_ROOT": str(data),
        "SECUBOX_MEDIA_ROOTS_FILE": str(roots),
        "SECUBOX_MEDIA_DENY_FILE": str(deny),
        "SECUBOX_MEDIA_MOUNT_ROOT": str(tmp_path / "media"),
        "SECUBOX_MEDIA_STATE_DIR": str(tmp_path / "state"),
        "SECUBOX_MEDIA_AUDIT": str(tmp_path / "audit.log"),
        "SECUBOX_MEDIA_AUTO_FILE": str(tmp_path / "auto.json"),
        "SECUBOX_MEDIA_EXTRA_ROOTS": "",
        "SECUBOX_MEDIA_RACINES_PY": str(PKG / "lib" / "racines.py"),
        "_DATA": str(data), "_T": str(tmp_path),
    }


def run(env, *args):
    p = subprocess.run(["bash", str(CTL), *args], capture_output=True, text=True, env=env, timeout=60)
    return json.loads(p.stdout.strip().splitlines()[-1]), p.returncode


def test_explore_data_marque_les_zones(env):
    d, rc = run(env, "explore", "")
    assert rc == 0 and d["ok"]
    par = {e["name"]: e for e in d["entries"]}
    for z in ("lxc", "secubox", "secubox-backups", "compta", "cles", "lien", "backups", "config-vault", "mailserver", "lib", "var"):
        assert par[z]["interdit"], z
        assert par[z]["raison"]
    assert not par["photos"]["interdit"]
    assert par["SHARE"]["racine"]
    # Noms seulement : aucune taille, aucun fichier.
    assert all(set(e) == {"name", "path", "interdit", "raison", "racine"} for e in d["entries"])


@pytest.mark.parametrize("sous", ["lxc", "lxc/web/rootfs", "secubox", "secubox-backups", "compta", "cles/.ssh"])
def test_explore_refuse_d_entrer_en_zone(env, sous):
    d, rc = run(env, "explore", env["_DATA"] + "/" + sous)
    assert rc != 0 and not d["ok"]


def test_explore_hors_data_refuse(env):
    d, rc = run(env, "explore", "/etc")
    assert not d["ok"]
    d, rc = run(env, "explore", env["_DATA"] + "/../ailleurs")
    assert not d["ok"]


@pytest.mark.parametrize("sous", ["lxc", "secubox", "secubox-backups", "compta", "cles", "lien", "", "lxc/web"])
def test_add_refuse_zones(env, sous):
    d, rc = run(env, "roots-add", "X", env["_DATA"] + ("/" + sous if sous else ""), "ro")
    assert not d["ok"], sous
    assert "Racines personnalisées" not in Path(env["SECUBOX_MEDIA_ROOTS_FILE"]).read_text()


def test_add_puis_del_double_tampon_et_audit(env):
    roots = Path(env["SECUBOX_MEDIA_ROOTS_FILE"])
    avant = roots.read_text()
    d, rc = run(env, "roots-add", "Photos", env["_DATA"] + "/photos", "rw")
    assert d["ok"], d
    assert Path(str(roots) + ".prev").read_text() == avant
    assert not (roots.parent / ".media.roots.ombre").exists()
    lst, _ = run(env, "roots")
    photos = [r for r in lst["roots"] if r["label"] == "Photos"][0]
    assert photos["kind"] == "perso" and photos["mode"] == "rw" and photos["exists"]
    # Le confinement suit : browse accepte la nouvelle racine.
    b, _ = run(env, "browse", env["_DATA"] + "/photos")
    assert b["ok"]
    dup, _ = run(env, "roots-add", "photos", env["_DATA"] + "/vide", "ro")
    assert not dup["ok"]
    r, _ = run(env, "roots-del", "Photos")
    assert r["ok"]
    b, _ = run(env, "browse", env["_DATA"] + "/photos")
    assert not b["ok"]
    audit = Path(env["SECUBOX_MEDIA_AUDIT"]).read_text().splitlines()
    actions = [json.loads(x)["action"] for x in audit]
    assert "racine-ajoutee" in actions and "racine-retiree" in actions


def test_del_refuse_racine_paquet(env):
    d, _ = run(env, "roots-del", "PeerTube")
    assert not d["ok"]


@pytest.mark.parametrize("label", ["a|b", "", "x" * 33, "../x", "é"])
def test_label_invalide(env, label):
    d, _ = run(env, "roots-add", label, env["_DATA"] + "/photos", "ro")
    assert not d["ok"]


def test_migration_garde_share_et_ignore_zone(env):
    roots = Path(env["SECUBOX_MEDIA_ROOTS_FILE"])
    roots.write_text(roots.read_text() + "Fuite | %s/lxc | ro\n" % env["_DATA"])
    d, _ = run(env, "roots-migrate")
    assert d["ok"] and d["deplacees"] == ["SHARE"]
    t = roots.read_text()
    assert "PeerTube" in t and "SHARE |" in t.split("Racines personnalisées")[1]
    lst, _ = run(env, "roots")
    par = {r["label"]: r for r in lst["roots"]}
    assert par["SHARE"]["kind"] == "perso" and par["SHARE"]["mode"] == "rw"
    assert par["Fuite"]["interdit"]
    # Racine interdite présente dans le fichier : jamais servie.
    b, _ = run(env, "browse", env["_DATA"] + "/lxc/web/rootfs/etc")
    assert not b["ok"]
    again, _ = run(env, "roots-migrate")
    assert again["deplacees"] == []
    # SHARE retirable depuis la page après migration.
    r, _ = run(env, "roots-del", "SHARE")
    assert r["ok"]


def test_lien_pose_apres_coup_retire_la_racine(env, tmp_path):
    run(env, "roots-add", "Photos", env["_DATA"] + "/photos", "ro")
    os.rename(env["_DATA"] + "/photos", env["_DATA"] + "/photos.old")
    os.symlink(env["_DATA"] + "/lxc", env["_DATA"] + "/photos")
    b, _ = run(env, "browse", env["_DATA"] + "/photos")
    assert not b["ok"]


def test_montages_lit_mountinfo(env, tmp_path):
    mi = tmp_path / "mountinfo"
    mi.write_text(
        "22 1 179:2 / / rw,relatime - ext4 /dev/mmcblk0p2 rw\n"
        "30 22 8:1 / %s rw,relatime - ext4 /dev/sda1 rw\n"
        "31 22 8:17 / %s/media/CLE ro,relatime - vfat /dev/sdb1 ro\n" % (env["_DATA"], env["_T"]))
    Path(env["SECUBOX_MEDIA_AUTO_FILE"]).write_text('{"ABCD-1234": {"rw": true, "label": "CLE"}}')
    e = dict(env, SECUBOX_MEDIA_MOUNTINFO=str(mi))
    d, _ = run(e, "montages")
    assert {m["target"] for m in d["systeme"]} == {"/", env["_DATA"]}
    assert d["module"][0]["ro"] is True
    assert d["automount"][0]["uuid"] == "ABCD-1234" and d["automount"][0]["rw"]


def test_smb_refuse_zone_interdite(env, tmp_path):
    e = dict(env, SECUBOX_SMB_ROOTS=env["_DATA"], SECUBOX_SMB_RACINES_PY=env["SECUBOX_MEDIA_RACINES_PY"],
             SECUBOX_SMB_AUDIT=str(tmp_path / "smb-audit.log"),
             SECUBOX_SMB_CONF=str(tmp_path / "ksmbd.conf"), SECUBOX_SMB_USERDB=str(tmp_path / "users.db"))
    p = subprocess.run(["bash", str(SMBCTL), "share-add", "fuite", env["_DATA"] + "/lxc", "--ro"],
                       capture_output=True, text=True, env=e, timeout=60)
    d = json.loads(p.stdout.strip().splitlines()[-1])
    assert not d["ok"] and "zone interdite" in d["error"]


def test_page_racines_et_routes_admin():
    src = (PKG / "www" / "media" / "index.html").read_text()
    for r in ("'/roots/explore?path='", "'/roots/add'", "'/roots/delete'", "'/montages'"):
        assert r in src
    assert "zone interdite" in src and "Système" in src and "Au démarrage" in src
    api = (PKG / "api" / "main.py").read_text()
    for route in ('"/roots/explore"', '"/roots/add"', '"/roots/delete"', '"/montages"'):
        bloc = api.split(route, 1)[1].split("\n\n\n", 1)[0]
        assert "require_jwt" in api.split(route, 1)[0].rsplit("\n", 2)[-1] + bloc, route


def test_rollback_et_audit_ferme(env, tmp_path):
    roots = Path(env["SECUBOX_MEDIA_ROOTS_FILE"])
    avant = roots.read_text()
    run(env, "roots-add", "Photos", env["_DATA"] + "/photos", "ro")
    d, _ = run(env, "roots-rollback")
    assert d["ok"] and roots.read_text() == avant
    # Audit impossible (chemin sous un fichier) : aucune modification.
    (tmp_path / "bloc").write_text("")
    e = dict(env, SECUBOX_MEDIA_AUDIT=str(tmp_path / "bloc" / "audit.log"))
    d, _ = run(e, "roots-add", "Photos", env["_DATA"] + "/photos", "ro")
    assert not d["ok"] and roots.read_text() == avant


def test_racine_perso_qui_recoit_une_cle_cesse_d_etre_servie(env):
    run(env, "roots-add", "Photos", env["_DATA"] + "/photos", "ro")
    (Path(env["_DATA"]) / "photos" / "id_ed25519").write_text("k")
    b, _ = run(env, "browse", env["_DATA"] + "/photos")
    assert not b["ok"]
