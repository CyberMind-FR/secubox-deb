# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""secubox-confiance-entree (#4216) : l'interface côté box opérateur n'accepte en bloc que le LAN ; l'administration
(9443) n'est jamais joignable depuis Internet, 443 et les leurres le restent."""
import importlib.machinery
import importlib.util
import shutil
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

RACINE = Path(__file__).resolve().parents[1]
OUTIL = RACINE / "sbin" / "secubox-confiance-entree"
BASE = RACINE / "nft" / "nftables.conf"
_charge = importlib.machinery.SourceFileLoader("secubox_confiance_entree", str(OUTIL))
g = importlib.util.module_from_spec(importlib.util.spec_from_loader("secubox_confiance_entree", _charge))
_charge.exec_module(g)

isole = pytest.mark.skipif(
    not (shutil.which("unshare") and shutil.which("nft") and shutil.which("nsenter"))
    or subprocess.run(["unshare", "-rn", "nft", "list", "ruleset"], capture_output=True).returncode != 0,
    reason="espace de noms réseau ou nft indisponible")

DEFAUT = {"tcp": [str(p) for p in g.LEURRES], "udp": [], "admin": ["9443"]}


def test_rendu_lan_puis_admin_jete_puis_ports_publics():
    t = g.rendre("eth2", DEFAUT, ["192.168.1.0/24"], ["fc00::/7", "fe80::/10"])
    r = g.regles(t)
    assert t.startswith(g.MARQUE) and 'iif "eth2" accept' not in t
    assert r[0].startswith('iifname "eth2" ip saddr { 192.168.1.0/24 } accept')
    assert "ip6 saddr { fc00::/7, fe80::/10 } accept" in r[1]
    assert "tcp dport { 9443 } counter drop" in r[2]
    assert "meta nfproto ipv4 tcp dport { 23, 110, 143," in r[3] and "443" not in r[3].split("{")[1].split(",")
    assert all('comment "secubox-confiance-entree eth2"' in x for x in r)


def test_config_refuse_admin_public_et_retrait_9443(tmp_path):
    f = tmp_path / "c.toml"
    for texte in ("ports_publics_tcp = [9443]", "admin = [22]", "autre = 1", 'ports_publics_udp = ["9-2"]'):
        f.write_text(texte)
        with pytest.raises(ValueError):
            g.lire_config(f)


def test_turn_garde_ses_ports(tmp_path, monkeypatch):
    t = tmp_path / "turnserver.conf"
    t.write_text("min-port=49152\nmax-port=65535\n")
    monkeypatch.setattr(g, "TURN", t)
    c = g.lire_config(tmp_path / "absent.toml")
    assert "3478" in c["tcp"] and c["udp"] == ["3478", "49152-65535"]


def test_bascule_une_transaction():
    chaine = textwrap.dedent('''\
        		tcp dport 22 ip saddr != { 10.0.0.0/8, 192.168.1.0/24 } drop # handle 11
        		iif "eth1" accept # handle 12
        		iif "eth2" accept # handle 13
        		ip saddr 10.0.0.0/8 accept # handle 14
    ''')
    assert g.handles_vivants("eth2", chaine) == [13]
    s = g.script_bascule("eth2", ["a", "b"], [13])
    assert s.splitlines() == ["insert rule inet filter input position 13 a",
                              "insert rule inet filter input position 13 b", "delete rule inet filter input handle 13"]


def test_base_garde_9443_avant_les_ports_ouverts():
    texte = BASE.read_text()
    assert texte.index("tcp dport 9443 ip saddr != {") < texte.index("nft-input-trust.d/*.nft\"") \
        < texte.index("tcp dport { 80, 443")


def test_postinst_et_rules_installent_l_outil():
    assert "secubox-confiance-entree appliquer" in (RACINE / "debian" / "postinst").read_text()
    assert "sbin/secubox-confiance-entree" in (RACINE / "debian" / "rules").read_text()


SCENARIO = r'''
set -e
T="$1"; PY="$2"; OUTIL="$3"
ip link set lo up
ip link add eth2 type veth peer name cli
unshare -n sleep 60 & C=$!
sleep 0.3
ip link set cli netns $C
ip addr add 192.168.1.200/24 dev eth2; ip link set eth2 up
ip route add default via 192.168.1.254 dev eth2
ip route add 203.0.113.0/24 dev eth2
nsenter -t $C -n sh -c 'ip link set lo up; ip addr add 192.168.1.10/24 dev cli; ip addr add 203.0.113.5/24 dev cli; ip link set cli up'
sed -e "s#/etc/secubox/hardening/#$T/#g" -e "s#/etc/nftables.d/#$T/d/#g" "$T/base.nft" > "$T/base-test.nft"
nft -f "$T/base-test.nft"
SECUBOX_CONFIANCE_DOSSIER="$T/nft-input-trust.d" SECUBOX_CONFIANCE_CONFIG="$T/absent.toml" \
  SECUBOX_CONFIANCE_TURN="$T/absent" SECUBOX_CONFIANCE_AUDIT="$T/audit.log" "$PY" -I "$OUTIL" appliquer
for p in 9443 443 3306 53; do "$PY" -I -c "
import socket,threading,time
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('0.0.0.0',$p)); s.listen(8)
time.sleep(40)" & done
sleep 0.5
for src in 192.168.1.10 203.0.113.5; do for p in 9443 443 3306 53; do
  if nsenter -t $C -n "$PY" -I -c "
import socket; s=socket.socket(); s.settimeout(1); s.bind(('$src',0)); s.connect(('192.168.1.200',$p))" 2>/dev/null
  then echo "$src:$p ouvert"; else echo "$src:$p ferme"; fi
done; done
nft -a list chain inet filter input | grep -c 'secubox-confiance-entree eth2' | sed 's/^/regles_marquees=/'
SECUBOX_CONFIANCE_DOSSIER="$T/nft-input-trust.d" SECUBOX_CONFIANCE_AUDIT="$T/audit.log" "$PY" -I "$OUTIL" retablir eth2
nft -a list chain inet filter input | grep -c 'iif "eth2" accept' | sed 's/^/ligne_origine=/'
'''


@isole
def test_bout_en_bout_lan_accepte_internet_refuse_sur_9443(tmp_path):
    (tmp_path / "nft-input-trust.d").mkdir()
    (tmp_path / "nft-site.d").mkdir()
    (tmp_path / "d").mkdir()
    (tmp_path / "nft-input-trust.d" / "eth2.nft").write_text('iif "eth2" accept\n')
    (tmp_path / "audit.log").write_text("")
    shutil.copy(BASE, tmp_path / "base.nft")
    r = subprocess.run(["unshare", "-rn", "--fork", "bash", "-c", SCENARIO, "x", str(tmp_path), sys.executable,
                        str(OUTIL)], capture_output=True, text=True, timeout=120)
    sortie = r.stdout
    assert r.returncode == 0, r.stderr + sortie
    attendu = {"192.168.1.10:9443 ouvert", "192.168.1.10:443 ouvert", "192.168.1.10:53 ouvert",
               "203.0.113.5:9443 ferme", "203.0.113.5:443 ouvert", "203.0.113.5:3306 ouvert",
               "203.0.113.5:53 ferme", "regles_marquees=4", "ligne_origine=1"}
    assert attendu <= set(sortie.split("\n")), sortie
    eth2 = (tmp_path / "nft-input-trust.d" / "eth2.nft").read_text()
    assert eth2.startswith(g.RETABLI) and 'iif "eth2" accept' in eth2
    assert (tmp_path / "nft-input-trust.d" / "eth2.nft.precedent").read_text().startswith(g.MARQUE)
    audit = (tmp_path / "audit.log").read_text()
    assert '"action": "applique"' in audit and '"action": "retabli"' in audit
