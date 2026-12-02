# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Relais vers un autre nœud du LAN (#4213).

A. [acme] relais : défi servi localement, sinon relayé au nœud.
B. [[tls_relais]] : sous-zones d'un nœud transmises par SNI, sans déchiffrer.
C. noeud on|off  : route sbxwaf d'un domaine racine vers un nœud.

L'exigence première : sans ces réglages, haproxy.cfg est OCTET POUR OCTET celui d'avant.
"""
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

SBIN = Path(__file__).resolve().parents[1] / "sbin"
CTL = SBIN / "haproxyctl"
RELAIS = SBIN / "secubox-haproxy-relais"

TOML_REF = """\
mode = "native"
http_port = 80
https_port = 443
stats_port = 8404
waf_enabled = true
waf_backend_ip = "127.0.0.1"
waf_backend_port = 8085

[vhosts.hall]
domain = "hall.gk2.secubox.in"
backend = "nginx_vhosts"
enabled = true
ssl = true

[backends.metablog]
mode = "http"
balance = "roundrobin"
servers = ["127.0.0.1:9091"]
"""

AB = """
[acme]
relais = ["192.168.1.9"]

[[tls_relais]]
suffixe = ".gk3.secubox.in"
cible = "192.168.1.9:443"
actif = true
"""


def _generer(tmp_path, toml: str, ctl: Path | None = None):
    """Comme test_onion_in_3112 : copie de haproxyctl sans root (/run/haproxy et propriétaire root adaptés)."""
    base = tmp_path
    for d in ("conf", "cfg", "cfgd", "bin", "run"):
        (base / d).mkdir(parents=True, exist_ok=True)
    faux = base / "bin" / "haproxy"
    faux.write_text("#!/bin/sh\nexit 0\n")
    faux.chmod(0o755)
    source = (ctl or CTL).read_text(encoding="utf-8")
    for avant, apres in (('mkdir -p "$CONFIG_DIR" /run/haproxy', f'mkdir -p "$CONFIG_DIR" {base / "run"}'),
                         ('install -m 0644 -o root -g root "$out"', 'install -m 0644 "$out"')):
        assert avant in source, f"adaptation de test périmée : {avant}"
        source = source.replace(avant, apres)
    copie = base / "haproxyctl"
    copie.write_text(source, encoding="utf-8")
    shutil.copy2(RELAIS, base / "secubox-haproxy-relais")        # l'aide est cherchée à côté du script
    conf = base / "conf" / "haproxy.toml"
    conf.write_text(toml)
    env = dict(os.environ,
               PATH=f"{base / 'bin'}{os.pathsep}{os.environ.get('PATH', '')}",
               SECUBOX_HAPROXY_CONF=str(conf), SECUBOX_HAPROXY_CONFIG_DIR=str(base / "cfg"),
               HAPROXY_DATA_PATH=str(base / "data"), HAPROXY_EXTRA_CFG_DIR=str(base / "cfgd"))
    p = subprocess.run(["bash", str(copie), "generate"], env=env, capture_output=True, text=True, timeout=120)
    cfg = base / "cfg" / "haproxy.cfg"
    texte = cfg.read_text() if p.returncode == 0 else ""
    return p, "\n".join(x for x in texte.splitlines() if not x.startswith("# Generated:"))


def _version_master(tmp_path) -> Path:
    """haproxyctl tel qu'il est sur master, pour l'égalité exacte."""
    racine = Path(__file__).resolve().parents[3]
    src = subprocess.run(["git", "-C", str(racine), "show", "master:packages/secubox-haproxy/sbin/haproxyctl"],
                         capture_output=True, text=True)
    if src.returncode != 0:
        pytest.skip("master introuvable dans le dépôt")
    f = tmp_path / "haproxyctl.master"
    f.write_text(src.stdout)
    return f


@pytest.mark.skipif(not shutil.which("bash"), reason="bash absent")
def test_sans_option_generation_identique_a_master(tmp_path):
    p_new, cfg_new = _generer(tmp_path / "n", TOML_REF)
    assert p_new.returncode == 0, p_new.stderr
    p_old, cfg_old = _generer(tmp_path / "o", TOML_REF, _version_master(tmp_path))
    assert p_old.returncode == 0, p_old.stderr
    assert cfg_new and cfg_new == cfg_old


def test_tls_relais_inactif_ne_change_rien(tmp_path):
    _, ref = _generer(tmp_path / "a", TOML_REF)
    inactif = '\n[[tls_relais]]\nsuffixe = ".gk3.secubox.in"\ncible = "192.168.1.9:443"\nactif = false\n'
    _, off = _generer(tmp_path / "b", TOML_REF + inactif)
    assert off == ref


def test_generation_avec_a_et_b(tmp_path):
    p, cfg = _generer(tmp_path, TOML_REF + AB)
    assert p.returncode == 0, p.stderr
    acme = cfg.split("\nbackend acme_challenge\n", 1)[1].split("\n\n", 1)[0]
    assert acme.index("server acme1 127.0.0.1:8880") < acme.index("server relais1 192.168.1.9:80")
    for ligne in ("balance first", "retry-on 404 conn-failure empty-response", "retries 1", "option redispatch 1"):
        assert ligne in acme
    https_in = cfg.split("\nfrontend https-in\n", 1)[1]
    assert https_in.startswith("    bind abns@secubox-https-in accept-proxy ssl crt ")
    assert "bind *:443 ssl" not in cfg
    sni = cfg.split("\nfrontend https-sni\n", 1)[1].split("\n\n", 1)[0]
    assert "bind *:443\n" in sni + "\n" and "mode tcp" in sni
    assert "tcp-request inspect-delay 5s" in sni
    assert "use_backend tls_relais_1 if { req.ssl_sni -m end -i .gk3.secubox.in }" in sni
    assert "default_backend https_local" in sni
    assert "server local abns@secubox-https-in send-proxy-v2" in cfg
    noeud = cfg.split("\nbackend tls_relais_1\n", 1)[1]
    assert "server noeud 192.168.1.9:443" in noeud and "send-proxy" not in noeud.split("\n\n")[0]


def test_ipv6_passe_par_le_frontal_sni(tmp_path):
    _, cfg = _generer(tmp_path, TOML_REF.replace('mode = "native"', 'mode = "native"\nipv6 = true') + AB)
    assert "bind :::443 v6only\n" in cfg and "bind :::443 v6only ssl" not in cfg


@pytest.mark.parametrize("ip", ["8.8.8.8", "127.0.0.1", "192.168.1.9; rm", "fe80::1", "", "169.254.1.1"])
def test_ip_publique_ou_invalide_refusee(tmp_path, ip):
    p, _ = _generer(tmp_path, TOML_REF + f'\n[acme]\nrelais = ["{ip}"]\n')
    assert p.returncode != 0
    p2, _ = _generer(tmp_path / "b", TOML_REF + f'\n[[tls_relais]]\nsuffixe = ".gk3.secubox.in"\ncible = "{ip}:443"\nactif = true\n')
    assert p2.returncode != 0


# ── interrupteurs ────────────────────────────────────────────────────────────────────────────────────────────────
def _env(tmp_path, ctl_rc=0):
    faux = tmp_path / "haproxyctl"
    faux.write_text(f"#!/bin/sh\necho \"$@\" >> {tmp_path}/appels\nexit {ctl_rc}\n")
    faux.chmod(0o755)
    return dict(os.environ, SECUBOX_HAPROXY_CONF=str(tmp_path / "haproxy.toml"),
                SBX_WAF_ROUTES=str(tmp_path / "routes.json"), SBX_NOEUD_ORIGINES=str(tmp_path / "origines.json"),
                SECUBOX_AUDIT_LOG=str(tmp_path / "audit.log"), SECUBOX_HAPROXYCTL=str(faux))


def _r(env, *args):
    return subprocess.run(["python3", str(RELAIS), *args], env=env, capture_output=True, text=True)


def test_tls_relais_on_off_idempotent(tmp_path):
    env = _env(tmp_path)
    (tmp_path / "haproxy.toml").write_text(TOML_REF)
    assert _r(env, "tls-relais", "on", ".gk3.secubox.in").returncode == 2        # non déclaré, pas de cible
    assert _r(env, "tls-relais", "on", ".gk3.secubox.in", "192.168.1.9:443").returncode == 0
    une = (tmp_path / "haproxy.toml").read_text()
    assert _r(env, "tls-relais", "on", ".gk3.secubox.in").returncode == 0
    assert (tmp_path / "haproxy.toml").read_text() == une
    assert _r(env, "tls-relais", "off", ".gk3.secubox.in").returncode == 0
    assert "actif = false" in (tmp_path / "haproxy.toml").read_text()
    assert _r(env, "tls-relais", "off", ".gk3.secubox.in").returncode == 0
    assert (tmp_path / "appels").read_text().count("generate") == 2
    assert len((tmp_path / "audit.log").read_text().splitlines()) == 2
    assert _r(env, "tls-relais", "on", ".gk3.secubox.in", "8.8.8.8:443").returncode == 2


def test_tls_relais_retour_arriere_si_generate_refuse(tmp_path):
    env = _env(tmp_path, ctl_rc=1)
    (tmp_path / "haproxy.toml").write_text(TOML_REF)
    assert _r(env, "tls-relais", "on", ".gk3.secubox.in", "192.168.1.9:443").returncode == 2
    assert (tmp_path / "haproxy.toml").read_text() == TOML_REF
    assert "tls_relais_refuse" in (tmp_path / "audit.log").read_text()


def test_noeud_on_off_restaure_la_route_locale(tmp_path):
    env = _env(tmp_path)
    routes = {"ai.secubox.in": ["192.168.1.200", 9080], "x.gk2.secubox.in": ["192.168.1.200", 9080]}
    (tmp_path / "routes.json").write_text(json.dumps(routes))
    assert _r(env, "noeud", "on", "ai.secubox.in", "192.168.1.9:9080").returncode == 0
    assert json.loads((tmp_path / "routes.json").read_text())["ai.secubox.in"] == ["192.168.1.9", 9080]
    assert _r(env, "noeud", "on", "ai.secubox.in", "192.168.1.9:9080").returncode == 0   # idempotent
    assert _r(env, "noeud", "on", "ai.secubox.in", "192.168.1.10:9080").returncode == 0  # l'origine reste la locale
    assert _r(env, "noeud", "off", "ai.secubox.in").returncode == 0
    assert json.loads((tmp_path / "routes.json").read_text()) == routes
    assert _r(env, "noeud", "off", "ai.secubox.in").returncode == 0
    assert json.loads((tmp_path / "routes.json").read_text()) == routes
    assert len((tmp_path / "audit.log").read_text().splitlines()) == 3


def test_noeud_refuse_ip_publique_et_table_illisible(tmp_path):
    env = _env(tmp_path)
    (tmp_path / "routes.json").write_text("{}")
    assert _r(env, "noeud", "on", "ai.secubox.in", "8.8.8.8:9080").returncode == 2
    assert _r(env, "noeud", "on", "ai.secubox.in", "192.168.1.9").returncode == 2       # port exigé
    (tmp_path / "routes.json").write_text("{tronqué")
    assert _r(env, "noeud", "on", "ai.secubox.in", "192.168.1.9:9080").returncode == 2
    assert (tmp_path / "routes.json").read_text() == "{tronqué"


def test_noeud_domaine_absent_puis_retire(tmp_path):
    env = _env(tmp_path)
    (tmp_path / "routes.json").write_text("{}")
    assert _r(env, "noeud", "on", "neuf.secubox.in", "192.168.1.9:9080").returncode == 0
    assert _r(env, "noeud", "off", "neuf.secubox.in").returncode == 0
    assert json.loads((tmp_path / "routes.json").read_text()) == {}


@pytest.mark.skipif(not shutil.which("haproxy"), reason="haproxy non installé localement")
def test_haproxy_valide_la_config_ab(tmp_path):
    _, cfg = _generer(tmp_path, TOML_REF + AB)
    f = tmp_path / "v.cfg"
    f.write_text(cfg)
    assert subprocess.run(["haproxy", "-c", "-f", str(f)]).returncode == 0


# --- #4231 : plusieurs relais ACME, IP ou IP:port, essayés dans l'ordre -------------------------------------------

def _section(cfg: str, entete: str) -> str:
    return cfg.split(f"\n{entete}\n", 1)[1].split("\n\n", 1)[0]


def test_un_relais_port_80_sortie_inchangee(tmp_path):
    """Compatibilité : ["IP"] et ["IP:80"] donnent la sortie d'avant #4231."""
    _, a = _generer(tmp_path / "a", TOML_REF + '\n[acme]\nrelais = ["192.168.1.9"]\n')
    _, b = _generer(tmp_path / "b", TOML_REF + '\n[acme]\nrelais = ["192.168.1.9:80"]\n')
    assert a == b
    acme = _section(a, "backend acme_challenge")
    assert "server relais1 192.168.1.9:80" in acme and "abns@" not in a


def test_plusieurs_relais_chaine_ordonnee(tmp_path):
    p, cfg = _generer(tmp_path, TOML_REF + '\n[acme]\nrelais = ["192.168.1.9", "10.10.0.8:9080"]\n')
    assert p.returncode == 0, p.stderr
    acme = _section(cfg, "backend acme_challenge")
    assert acme.index("server acme1 127.0.0.1:8880") < acme.index("server suite abns@secubox-acme-relais-1")
    assert "http-request del-header X-Acme-Relais-Host" in acme
    for ligne in ("balance first", "retry-on 404 conn-failure empty-response", "retries 1", "option redispatch 1"):
        assert ligne in acme
    f1 = _section(cfg, "frontend acme-relais-1")
    assert "bind abns@secubox-acme-relais-1" in f1 and "default_backend acme_relais_1" in f1
    r1 = _section(cfg, "backend acme_relais_1")
    assert r1.index("server relais1 192.168.1.9:80") < r1.index("server suite abns@secubox-acme-relais-2")
    assert "retry-on 404" in r1 and "set-header Host secubox-acme-relais.invalid" not in r1   # port 80 : Host gardé
    r2 = _section(cfg, "backend acme_relais_2")
    assert "server relais2 10.10.0.8:9080" in r2 and "suite" not in r2                        # dernier maillon
    assert "http-request set-header Host secubox-acme-relais.invalid" in r2                   # :9080 -> default_server
    f2 = _section(cfg, "frontend acme-relais-2")
    assert "set-header Host %[req.hdr(x-acme-relais-host)]" in f2


@pytest.mark.parametrize("valeur", [
    '["192.168.1.9", "192.168.1.9"]', '["192.168.1.9", "192.168.1.9:80"]',   # doublons
    '["192.168.1.9:0"]', '["192.168.1.9:65536"]', '["192.168.1.9:"]', '["192.168.1.9:http"]',
    '["8.8.8.8:80"]', '["192.168.1.9", "1.1.1.1"]', '[1]',
])
def test_relais_acme_refuses(tmp_path, valeur):
    p, _ = _generer(tmp_path, TOML_REF + f'\n[acme]\nrelais = {valeur}\n')
    assert p.returncode != 0


def test_relais_acme_valides_sortie_aide():
    env = dict(os.environ)
    import tempfile
    with tempfile.NamedTemporaryFile("w", suffix=".toml", delete=False) as fh:
        fh.write('[acme]\nrelais = ["192.168.1.9", "10.10.0.8:9080", "172.16.0.1:65535"]\n')
    env["SECUBOX_HAPROXY_CONF"] = fh.name
    p = subprocess.run([str(RELAIS), "acme-ip"], env=env, capture_output=True, text=True)
    os.unlink(fh.name)
    assert p.returncode == 0, p.stderr
    assert p.stdout.split() == ["192.168.1.9:80", "10.10.0.8:9080", "172.16.0.1:65535"]
