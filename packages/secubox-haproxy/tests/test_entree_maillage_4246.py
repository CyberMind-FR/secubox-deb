# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Entrée maillée dédiée (#4246) : le trafic renvoyé par un pair ne partage jamais le frontal d'administration.

Constat gk1 (02/12) : depuis 10.10.0.2 avec « Host: 1.2.3.4 », https-in servait l'administration (webui_direct).
"""
import importlib.machinery
import importlib.util
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from tests.test_relais_noeud_4213 import TOML_REF, _version_master

SBIN = Path(__file__).resolve().parents[1] / "sbin"
CTL = SBIN / "haproxyctl"
RELAIS = SBIN / "secubox-haproxy-relais"

ENTREE = '\n[[entree_maillage]]\nport = 8443\npairs = ["10.10.0.2"]\n'

pytestmark = pytest.mark.skipif(not shutil.which("bash"), reason="bash absent")


def _generer(tmp_path, toml: str, ctl: Path | None = None, ip: str = "10.10.0.8", cfgd: str | None = None):
    base = tmp_path
    for d in ("conf", "cfg", "cfgd", "bin", "run", "nft"):
        (base / d).mkdir(parents=True, exist_ok=True)
    faux = base / "bin" / "haproxy"
    faux.write_text("#!/bin/sh\nexit 0\n")
    faux.chmod(0o755)
    source = (ctl or CTL).read_text(encoding="utf-8")
    for avant, apres in (('mkdir -p "$CONFIG_DIR" /run/haproxy', f'mkdir -p "$CONFIG_DIR" {base / "run"}'),
                         ('install -m 0644 -o root -g root "$out"', 'install -m 0644 "$out"')):
        assert avant in source
        source = source.replace(avant, apres)
    copie = base / "haproxyctl"
    copie.write_text(source, encoding="utf-8")
    shutil.copy2(RELAIS, base / "secubox-haproxy-relais")
    if cfgd:
        (base / "cfgd" / "extra.cfg").write_text(cfgd)
    conf = base / "conf" / "haproxy.toml"
    conf.write_text(toml)
    env = dict(os.environ,
               PATH=f"{base / 'bin'}{os.pathsep}{os.environ.get('PATH', '')}",
               SECUBOX_HAPROXY_CONF=str(conf), SECUBOX_HAPROXY_CONFIG_DIR=str(base / "cfg"),
               HAPROXY_DATA_PATH=str(base / "data"), HAPROXY_EXTRA_CFG_DIR=str(base / "cfgd"),
               SECUBOX_HAPROXY_MESH_IP=ip, SECUBOX_AUDIT_LOG=str(base / "audit.log"),
               SECUBOX_HAPROXY_ENTREE_NFT=str(base / "nft" / "entree.nft"))
    p = subprocess.run(["bash", str(copie), "generate"], env=env, capture_output=True, text=True, timeout=120)
    cfg = base / "cfg" / "haproxy.cfg"
    texte = cfg.read_text() if p.returncode == 0 else ""
    return p, "\n".join(x for x in texte.splitlines() if not x.startswith("# Generated:")), base


def _frontal(cfg: str) -> str:
    return cfg.split("\nfrontend entree-maillage-8443\n", 1)[1].split("\n\n", 1)[0]


def test_table_absente_cfg_identique_a_master(tmp_path):
    p_new, cfg_new, base = _generer(tmp_path / "n", TOML_REF)
    assert p_new.returncode == 0, p_new.stderr
    p_old, cfg_old, _ = _generer(tmp_path / "o", TOML_REF, _version_master(tmp_path))
    assert p_old.returncode == 0, p_old.stderr
    assert cfg_new and cfg_new == cfg_old
    assert not (base / "nft" / "entree.nft").exists()


@pytest.mark.skipif(os.geteuid() == 0, reason="en root, nft serait appliqué à chaud")
def test_frontal_dedie(tmp_path):
    p, cfg, base = _generer(tmp_path, TOML_REF + ENTREE)
    assert p.returncode == 0, p.stderr
    fe = _frontal(cfg)
    binds = [x.strip() for x in fe.splitlines() if x.strip().startswith("bind ")]
    assert binds == ["bind 10.10.0.8:8443 freebind ssl crt /srv/haproxy/certs/ ssl-min-ver TLSv1.3"]
    assert "    tcp-request connection reject unless { src 10.10.0.2 }" in fe.splitlines()
    assert "default_backend sbxwaf_inspector" in fe
    assert "http-request del-header X-SecuBox-LAN" in fe
    for interdit in ("webui_direct", "is_webui_admin", "hote_ip", "src_privee", "acme", "redirect", "use_backend"):
        assert interdit not in fe, interdit
    # https-in ne change pas
    _, ref, _ = _generer(tmp_path / "ref", TOML_REF)
    assert cfg.split("\nfrontend https-in\n", 1)[1].split("\n\n", 1)[0] == \
        ref.split("\nfrontend https-in\n", 1)[1].split("\n\n", 1)[0]
    nft = (base / "nft" / "entree.nft").read_text()
    assert 'insert rule inet filter input iifname "wg-mesh" tcp dport 8443 ip saddr != { 10.10.0.2 } drop' in nft
    assert 'add rule inet filter input iifname "wg-mesh" ip saddr { 10.10.0.2 } tcp dport 8443 accept' in nft
    # retrait de la table : drop-in retiré, cfg revenu à la référence
    p2, cfg2, _ = _generer(tmp_path, TOML_REF)
    assert p2.returncode == 0 and cfg2 == ref
    assert not (base / "nft" / "entree.nft").exists()


@pytest.mark.parametrize("bloc,attendu", [
    ('port = 8404\npairs = ["10.10.0.2"]', "déjà pris"),
    ('port = 8085\npairs = ["10.10.0.2"]', "déjà pris"),
    ('port = 80\npairs = ["10.10.0.2"]', "1024-65535"),
    ('port = 70000\npairs = ["10.10.0.2"]', "1024-65535"),
    ('port = 8443\npairs = ["192.168.1.5"]', "hors du maillage"),
    ('port = 8443\npairs = ["10.10.0.0"]', "hors du maillage"),
    ('port = 8443\npairs = []', "pairs"),
    ('port = 8443\npairs = ["10.10.0.2", "10.10.0.2"]', "double"),
    ('port = 8443\npairs = ["10.10.0.2"]\nbackend = "x"', "clé inconnue"),
])
def test_refus(tmp_path, bloc, attendu):
    p, cfg, base = _generer(tmp_path, TOML_REF + "\n[[entree_maillage]]\n" + bloc + "\n")
    assert p.returncode != 0 and cfg == ""
    assert attendu in p.stderr
    assert not (base / "cfg" / "haproxy.cfg").exists()


def test_refus_port_cfgd_et_ip_maillee(tmp_path):
    p, _, _ = _generer(tmp_path / "a", TOML_REF + ENTREE, cfgd="frontend x\n    bind 192.168.1.1:8443 ssl\n")
    assert p.returncode != 0 and "déjà pris" in p.stderr
    p, _, _ = _generer(tmp_path / "b", TOML_REF + ENTREE, ip="192.168.1.10")
    assert p.returncode != 0 and "hors du maillage" in p.stderr


def test_double_port_refuse():
    chargeur = importlib.machinery.SourceFileLoader("relais_4246", str(RELAIS))
    spec = importlib.util.spec_from_loader("relais_4246", chargeur)
    m = importlib.util.module_from_spec(spec)
    chargeur.exec_module(m)
    conf = {"entree_maillage": [{"port": 8443, "pairs": ["10.10.0.2"]}, {"port": 8443, "pairs": ["10.10.0.3"]}]}
    with pytest.raises(m.Refus, match="déjà pris"):
        m.entrees_maillage(conf)
    ok = m.entrees_maillage({"entree_maillage": [{"port": 8443, "pairs": ["10.10.0.2", "10.10.0.3"]}]})
    assert ok == [{"port": 8443, "pairs": ["10.10.0.2", "10.10.0.3"]}]
