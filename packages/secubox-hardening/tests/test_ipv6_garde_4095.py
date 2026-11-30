# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""secubox-ipv6-garde (#4095, audit #4091 constat A7) : SSH et ports internes fermés à l'Internet IPv6."""
import importlib.machinery
import importlib.util
import shutil
import subprocess
import textwrap
from pathlib import Path

import pytest

RACINE = Path(__file__).resolve().parents[1]
OUTIL = RACINE / "sbin" / "secubox-ipv6-garde"
_charge = importlib.machinery.SourceFileLoader("secubox_ipv6_garde", str(OUTIL))
g = importlib.util.module_from_spec(importlib.util.spec_from_loader("secubox_ipv6_garde", _charge))
_charge.exec_module(g)

isole = pytest.mark.skipif(
    not (shutil.which("unshare") and shutil.which("nft"))
    or subprocess.run(["unshare", "-rn", "nft", "list", "ruleset"], capture_output=True).returncode != 0,
    reason="espace de noms réseau ou nft indisponible")

# Le fichier posé à la main sur gk2 (#2938), préfixe remplacé par un préfixe de documentation.
MANUEL = textwrap.dedent('''\
    # #2938 phase 1, etape 2 : ce qui ne doit JAMAIS etre joignable depuis l Internet IPv6, pose AVANT l ouverture.
    table inet secubox_ipv6_garde {
    	chain input {
    		type filter hook input priority filter - 10; policy accept;
    		ip6 saddr { 2001:db8:dec:c4e0::/60, fe80::/10, fc00::/7, ::1 } return
    		ip6 nexthdr { tcp, udp } th dport { 22, 53, 3306, 5432, 6379, 8404, 9080, 9200, 9443, 27017 } counter name "ipv6_garde_ports" drop comment "ports internes"
    	}
    	counter ipv6_garde_ports { }
    }
''')


def test_defauts_et_refus(tmp_path):
    c = g.lire_config(tmp_path / "absent.toml")
    assert c == {"confiance": [], "ports": g.PORTS_DEFAUT} and 22 in c["ports"]
    for texte in ('ports = [80]', 'confiance = ["10.0.0.0/8"]', 'confiance = ["::/0"]', 'ports = [0, 22]', 'autre = 1'):
        f = tmp_path / "a.toml"
        f.write_text(texte)
        with pytest.raises(ValueError):
            g.lire_config(f)


def test_rendu_lan_connecte_et_confiance():
    texte = g.rendre({"confiance": ["2001:db8:dec:c4e0::/60"], "ports": [22, 9080]}, ["2001:db8:dec:c4e1::/64"])
    assert texte.startswith(g.MARQUE) and "flush ruleset" not in texte
    for p in ("::1/128", "fe80::/10", "fc00::/7", "2001:db8:dec:c4e0::/60"):      # c4e1::/64 est dans le /60 : fusionné
        assert p in texte
    chaine = texte.split("chain input")[1]
    assert chaine.index("@confiance return") < chaine.index("th dport { 22, 9080 }")


def test_reprise_du_fichier_manuel_sans_perte(tmp_path, monkeypatch):
    rendu, cfg = tmp_path / "zz-secubox-ipv6-garde.nft", tmp_path / "ipv6-garde.toml"
    rendu.write_text(MANUEL)
    (tmp_path / "audit.log").touch()
    monkeypatch.setattr(g, "RENDU", rendu)
    monkeypatch.setattr(g, "CONFIG", cfg)
    monkeypatch.setattr(g, "AUDIT", tmp_path / "audit.log")
    assert g.reprendre_fichier_manuel() == ["2001:db8:dec:c4e0::/60"]
    assert g.lire_config(cfg)["confiance"] == ["2001:db8:dec:c4e0::/60"]
    assert (tmp_path / "zz-secubox-ipv6-garde.nft.manuel").read_text() == MANUEL
    rendu.write_text(g.rendre(g.lire_config(cfg), []))
    assert g.reprendre_fichier_manuel() == []                 # une fois rendu par l'outil : plus de reprise


SONDE = textwrap.dedent('''
    import socket, sys
    srv = socket.socket(socket.AF_INET6); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("2001:db8:1::1", 22)); srv.listen(16)
    def essai(src):
        s = socket.socket(socket.AF_INET6); s.settimeout(0.3)
        try:
            s.bind((src, 0)); s.connect(("2001:db8:1::1", 22)); return "ouvert"
        except OSError:
            return "ferme"
        finally:
            s.close()
    print(essai("2001:db8:1::2"), essai("2001:db8:99::9"))
''')


@isole
def test_ssh_ipv6_lan_passe_internet_jete(tmp_path):
    """2001:db8:1::/64 est le LAN (préfixe connecté de la box), 2001:db8:99::9 vient d'Internet."""
    (tmp_path / "sonde.py").write_text(SONDE)
    cfg, rendu = tmp_path / "ipv6-garde.toml", tmp_path / "zz.nft"
    script = f"""set -e
ip link set lo up
ip -6 addr add 2001:db8:1::1/64 dev lo nodad
ip -6 addr add 2001:db8:1::2/64 dev lo nodad
ip -6 addr add 2001:db8:99::9/128 dev lo nodad      # /128 : pas un préfixe connecté
touch {tmp_path}/audit.log
export SECUBOX_IPV6_GARDE_CONFIG={cfg} SECUBOX_IPV6_GARDE_RENDU={rendu} SECUBOX_IPV6_GARDE_AUDIT={tmp_path}/audit.log
echo 'confiance = ["2001:db8:1::/64"]' > {cfg}
python3 {OUTIL} appliquer >/dev/null
for motif in 'iif "lo" accept' 'fib saddr type local accept'; do
  nft delete rule inet secubox_ipv6_garde input handle $(nft -a list chain inet secubox_ipv6_garde input | grep -F "$motif" | awk '{{print $NF}}')
done
python3 {tmp_path}/sonde.py
python3 {OUTIL} appliquer | grep -c "déjà à jour" || true
"""
    r = subprocess.run(["unshare", "-rn", "bash", "-c", script], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    sortie = r.stdout.split()
    assert sortie[:2] == ["ouvert", "ferme"], r.stdout + r.stderr
    assert '"action": "applique"' in (tmp_path / "audit.log").read_text()


@isole
def test_le_rendu_remplace_la_table_manuelle(tmp_path):
    """La table posée à la main (même nom) est remplacée en une transaction, sans fenêtre ouverte."""
    rendu = g.rendre({"confiance": ["2001:db8:dec:c4e0::/60"], "ports": g.PORTS_DEFAUT}, [])
    script = f"nft -f - <<'X'\n{MANUEL}X\nnft -f - <<'X'\n{rendu}X\nnft list table inet secubox_ipv6_garde | grep -c 'set confiance'\n"
    r = subprocess.run(["unshare", "-rn", "bash", "-c", script], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0 and r.stdout.strip() == "1", r.stdout + r.stderr


def test_plages_qui_se_recouvrent_fusionnees():
    """Cas de gk2 : le /64 du LAN dans le /60 délégué, un /64 de conteneurs dans fc00::/7 — nft refusait le rendu."""
    texte = g.rendre({"confiance": ["2001:db8:dec:c4e0::/60"], "ports": [22]}, ["2001:db8:dec:c4e0::/64", "fc42:5009:1:2::/64"])
    assert "2001:db8:dec:c4e0::/64" not in texte and "fc42:5009" not in texte and "2001:db8:dec:c4e0::/60" in texte
    if shutil.which("unshare") and shutil.which("nft") \
            and subprocess.run(["unshare", "-rn", "nft", "list", "ruleset"], capture_output=True).returncode == 0:
        r = subprocess.run(["unshare", "-rn", "nft", "-c", "-f", "-"], input=texte, capture_output=True, text=True)
        assert r.returncode == 0, r.stderr
