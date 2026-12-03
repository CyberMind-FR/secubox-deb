# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
"""Aucune image ne sort avec un secret de construction (#3518)."""
import json
import subprocess
from pathlib import Path

import pytest

RACINE = Path(__file__).resolve().parents[1]
LIB = RACINE / "image/lib/purger-secrets.sh"
BUILDERS = ["build-image", "build-live-usb", "build-rpi-usb", "build-ebin-live-usb", "build-mochabin-live-usb", "build-installer-iso"]


def purge(r):
    return subprocess.run(["bash", "-c", f'source "{LIB}"; purger_secrets "$1"', "_", str(r)], capture_output=True, text=True, timeout=30, check=False)


def service_premier(r):
    f = r / "usr/lib/systemd/system/secubox-secrets-premier.service"
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text("[Unit]\n")


def test_purge_refusee_sans_service_de_recreation(tmp_path):
    (tmp_path / "etc/ssh").mkdir(parents=True)
    (tmp_path / "etc/ssh/ssh_host_rsa_key").write_text("secret")
    assert purge(tmp_path).returncode == 3
    assert (tmp_path / "etc/ssh/ssh_host_rsa_key").exists()


def test_purge_tout_le_dossier_des_secrets(tmp_path):
    service_premier(tmp_path)
    for f in ["etc/secubox/secrets/nouveau", "etc/secubox/toolbox/ca/key.pem", "var/lib/secubox-pilotage-relais/relais.key"]:
        (tmp_path / f).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / f).write_text("secret")
    assert purge(tmp_path).returncode == 0
    assert not list((tmp_path / "etc/secubox").rglob("nouveau")) and not (tmp_path / "etc/secubox/toolbox/ca/key.pem").exists()
    assert (tmp_path / "etc/secubox/toolbox/ca").is_dir()


def test_purge_refuse_une_cle_privee_restante(tmp_path):
    service_premier(tmp_path)
    f = tmp_path / "etc/autre/cle"
    f.parent.mkdir(parents=True)
    f.write_text("-----BEGIN " + "PRIVATE KEY-----\n")
    r = purge(tmp_path)
    assert r.returncode == 1 and "clé privée" in r.stderr


def test_purge(tmp_path):
    service_premier(tmp_path)
    for f in ["etc/ssh/ssh_host_ed25519_key", "etc/ssh/ssh_host_rsa_key.pub", "etc/secubox/secrets/oidc/signing.pem", "etc/secubox/tls/key.pem",
              "etc/secubox/secrets/p2p/x", "etc/machine-id", "var/lib/dbus/machine-id", "etc/ssh/sshd_config"]:
        (tmp_path / f).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / f).write_text("secret")
    (tmp_path / "etc/secubox/users.json").write_text(json.dumps({"version": 2, "users": [{"username": "admin"}, {"username": "runnervmabc"}]}))
    assert purge(tmp_path).returncode == 0
    assert not list((tmp_path / "etc/ssh").glob("ssh_host_*")) and (tmp_path / "etc/ssh/sshd_config").exists()
    assert not (tmp_path / "etc/secubox/tls/key.pem").exists() and not (tmp_path / "etc/secubox/secrets/p2p").exists()
    assert (tmp_path / "etc/machine-id").read_text() == ""
    assert [u["username"] for u in json.loads((tmp_path / "etc/secubox/users.json").read_text())["users"]] == ["admin"]


def test_racine_refusee():
    assert purge("/").returncode == 2


@pytest.mark.parametrize("nom", BUILDERS)
def test_chaque_image_purge_avant_empaquetage(nom):
    s = (RACINE / f"image/{nom}.sh").read_text(encoding="utf-8")
    assert 'purger_secrets "${ROOTFS}"' in s
    if "mksquashfs \"${ROOTFS}\"" in s:
        assert s.index('purger_secrets "${ROOTFS}"') < s.rindex('mksquashfs "${ROOTFS}"')


def test_purge_compte_service_posture_et_mime_imagemagick_4293(tmp_path):
    service_premier(tmp_path)
    cle = tmp_path / "etc/secubox-comptes-service-prive/posture-lecture/posture-lecture.pem"
    pub = tmp_path / "etc/secubox-comptes-service/posture-lecture/abc.pub"
    mime = tmp_path / "etc/ImageMagick-7/mime.xml"
    for f, t in [(cle, "-----BEGIN " + "PRIVATE KEY-----\n"), (pub, "pub"), (mime, "<magic>-----BEGIN " + "PRIVATE KEY</magic>")]:
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(t)
    r = purge(tmp_path)
    assert r.returncode == 0, r.stderr
    assert not cle.exists() and not pub.exists() and cle.parent.is_dir() and mime.exists()
