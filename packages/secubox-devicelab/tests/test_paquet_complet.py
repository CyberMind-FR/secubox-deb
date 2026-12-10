# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Empaquetage complet de DeviceLab (T12, ref #4637) : debian/rules installe chaque ressource à son chemin."""
import re
from pathlib import Path

PKG = Path(__file__).resolve().parents[1]
RULES = (PKG / "debian/rules").read_text()
R = "$(R)"

ATTENDUS = {
    "sbin/secubox-devicelabctl": "/usr/sbin/secubox-devicelabctl",
    "sbin/secubox-devicelab-verifie": "/usr/sbin/secubox-devicelab-verifie",
    "sbin/secubox-devicelab-prep": "/usr/sbin/secubox-devicelab-prep",
    "sbin/secubox-devicelab-image": "/usr/sbin/secubox-devicelab-image",
    "sbin/secubox-devicelab-detruire": "/usr/sbin/secubox-devicelab-detruire",
    "sbin/secubox-devicelab-demande": "/usr/sbin/secubox-devicelab-demande",
    "sbin/secubox-devicelab-passer": "/usr/sbin/secubox-devicelab-passer",
    "www/devicelab/index.html": "/usr/share/secubox/www/devicelab/index.html",
    "nft/secubox-devicelab.nft": "/usr/share/secubox-devicelab/secubox-devicelab.nft",
    "lxc/commun.conf": "/usr/share/secubox-devicelab/commun.conf",
    "lxc/modele.conf.in": "/usr/share/secubox-devicelab/modele.conf.in",
    "systemd/secubox-devicelab-api.service": "/lib/systemd/system/secubox-devicelab-api.service",
    "systemd/secubox-devicelab-prep.service": "/lib/systemd/system/secubox-devicelab-prep.service",
    "systemd/secubox-devicelab-puits.service": "/lib/systemd/system/secubox-devicelab-puits.service",
    "systemd/secubox-devicelab@.service": "/lib/systemd/system/secubox-devicelab@.service",
    "systemd/secubox-devicelab-demande.path": "/lib/systemd/system/secubox-devicelab-demande.path",
    "systemd/secubox-devicelab-demande.service": "/lib/systemd/system/secubox-devicelab-demande.service",
    "apparmor/secubox-devicelab-api": "/etc/apparmor.d/secubox-devicelab-api",
    "apparmor/secubox-devicelab-puits": "/etc/apparmor.d/secubox-devicelab-puits",
    "nginx/devicelab.conf": "/etc/nginx/secubox-routes.d/devicelab.conf",
    "menu.d/480-devicelab.json": "/usr/share/secubox/menu.d/480-devicelab.json",
    "debian/secubox-devicelab.sudoers": "/etc/sudoers.d/secubox-devicelab",
    "conf/devicelab.toml": "/etc/secubox/devicelab/devicelab.toml",
}


def test_chaque_fichier_installe_a_son_chemin():
    for src, dst in ATTENDUS.items():
        assert (PKG / src).is_file(), src
        assert re.search(rf"install .*{re.escape(src)} {re.escape(R + dst)}\b", RULES), (src, dst)


def test_repertoires_installes():
    for motif in (r"devicelab/\*\.py \$\(R\)/usr/lib/secubox/devicelab/devicelab/",
                  r"api/\*\.py \$\(R\)/usr/lib/secubox/devicelab/api/",
                  r"www/devicelab/i18n/\*\.json",
                  r"modeles\.d/\*\.toml \$\(R\)/etc/secubox/devicelab/modeles\.d/"):
        assert re.search(motif, RULES), motif


def test_tout_sbin_et_toute_unite_installes():
    for f in list((PKG / "sbin").iterdir()) + list((PKG / "systemd").iterdir()) + list((PKG / "apparmor").iterdir()):
        assert f.name in RULES, f.name


def test_modes_sensibles():
    assert "install -D -m 0440 debian/secubox-devicelab.sudoers" in RULES
    assert "install -D -m 0640 conf/devicelab.toml" in RULES
    assert "dh_installsystemd --no-enable --no-start" in RULES


def test_version_et_maintainer():
    ch = (PKG / "debian/changelog").read_text().splitlines()[0]
    m = re.fullmatch(r"secubox-devicelab \(([0-9]+\.[0-9]+\.[0-9]+-[0-9]+~trixie1)\) trixie; urgency=\w+", ch)
    assert m, ch
    ctl = (PKG / "debian/control").read_text()
    assert "Maintainer: Gérald Kerma <devel@cybermind.fr>" in ctl
    assert "secubox-sas-banc (>= 0.16.0~)" in ctl
    assert (PKG / "debian/compat").read_text().strip() == "13"
    assert "Standards-Version: 4.6.2" in ctl


def test_postinst_prerm_sans_double_enable():
    post = (PKG / "debian/postinst").read_text()
    pre = (PKG / "debian/prerm").read_text()
    for u in ("secubox-devicelab-prep.service", "secubox-devicelab-puits.service", "secubox-devicelab-api.service",
              "secubox-devicelab-demande.path"):
        assert u in post and u in pre, u
    assert "systemctl enable --now" in post and "systemctl stop" in pre
    # dh_installsystemd ne fait rien (--no-enable --no-start) : un seul enable, celui du postinst.
    assert post.count("#DEBHELPER#") == 1
    assert "/var/lib/secubox-devicelab-sessions" in post


def test_unites_run_0750():
    for f in (PKG / "systemd").glob("*.service"):
        for m in re.findall(r"RuntimeDirectoryMode=(\d+)", f.read_text()):
            assert m == "0750", f.name


def test_passages_sur_data():
    """Passages sur /data/devicelab/passages (racine eMMC pleine sur gk6) : code, unités, AppArmor, postinst."""
    for f in ("api/main.py", "devicelab/clone.py", "sbin/secubox-devicelabctl", "apparmor/secubox-devicelab-api",
              "apparmor/secubox-devicelab-puits", "systemd/secubox-devicelab-puits.service", "debian/postinst"):
        t = (PKG / f).read_text()
        assert "data/devicelab/passages" in t and "var/lib/secubox-devicelab/" not in t, f
    assert "-m 0750 /data/devicelab/passages" in (PKG / "debian/postinst").read_text()
    assert "deny /data/devicelab/** rwx" not in (PKG / "apparmor/secubox-devicelab-api").read_text()
