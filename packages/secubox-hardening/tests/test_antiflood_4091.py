# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""secubox-antiflood (#4091) : rendu, validation, modes observe / enforce, retour arrière.

Les essais de trafic tournent dans un espace de noms réseau jetable (`unshare -rn`) ; sans lui, ils sont sautés.
"""
import importlib.machinery
import importlib.util
import json
import shutil
import subprocess
import textwrap
from pathlib import Path

import pytest

RACINE = Path(__file__).resolve().parents[1]
OUTIL = RACINE / "sbin" / "secubox-antiflood"
_charge = importlib.machinery.SourceFileLoader("secubox_antiflood", str(OUTIL))
af = importlib.util.module_from_spec(importlib.util.spec_from_loader("secubox_antiflood", _charge))
_charge.exec_module(af)

isole = pytest.mark.skipif(
    not (shutil.which("unshare") and shutil.which("nft"))
    or subprocess.run(["unshare", "-rn", "nft", "list", "ruleset"], capture_output=True).returncode != 0,
    reason="espace de noms réseau ou nft indisponible")


def test_defauts_en_observation(tmp_path):
    c = af.lire_config(tmp_path / "absent.toml")
    assert c["mode"] == "observe" and c["icmp_echo_par_s"] == 20 and c["tcp6_connexions"] == 256
    livree = af.lire_config(RACINE / "conf" / "antiflood.toml")
    assert livree == c                                    # le fichier livré dit exactement les défauts du code


@pytest.mark.parametrize("texte", ['mode = "bannir"', '[seuils]\nicmp_echo_par_s = 0', '[seuils]\nudp_nouveaux_par_s = "50"',
                                   '[seuils]\ninconnu = 3', '[seuils]\ntcp6_connexions = true'])
def test_configuration_invalide_refusee(tmp_path, texte):
    f = tmp_path / "a.toml"
    f.write_text(texte, encoding="utf-8")
    with pytest.raises(ValueError):
        af.lire_config(f)


def test_observe_ne_jette_rien_enforce_jette():
    obs = af.rendre({**af.lire_config(Path("/absent")), "mode": "observe"})
    enf = af.rendre({**af.lire_config(Path("/absent")), "mode": "enforce"})
    assert "drop" not in obs.split("chain verdict")[1].split("}")[0]
    assert 'counter name "jetes" drop' in enf.split("chain verdict")[1].split("}")[0]
    for texte in (obs, enf):
        assert "flush ruleset" not in texte                      # jamais : les tables des autres services survivent
        assert "icmp type echo-request" in texte and "nd-neighbor" not in texte   # seul l'écho est limité
        assert "192.168.0.0/16" in texte and "fe80::/10" in texte and "100.64.0.0/10" in texte
        assert texte.count("ct state new") == 2                  # seules les ouvertures de flux UDP sont comptées
        assert "update @icmp4 { ip saddr limit rate" in texte    # l'écho est tenu PAR SOURCE (relecture : seau global)
        assert "fib saddr type local accept" in texte and "udp dport { 67, 68 } accept" in texte


def test_lan_ipv6_public_exempte():
    """Relecture #4091 : un LAN de Freebox est un /64 PUBLIC ; ses préfixes connectés ne sont jamais limités."""
    texte = af.rendre(af.lire_config(Path("/absent")), ["2001:db8:4:1::/64", "2001:db8:4:1::/64"])
    assert "elements = { 2001:db8:4:1::/64 }" in texte and "ip6 saddr @confiance6 accept" in texte
    regles = texte.split("chain input")[1]
    assert regles.index("@confiance6 accept") < regles.index("icmpv6 type echo-request")


@isole
@pytest.mark.parametrize("mode", ["observe", "enforce"])
def test_rendu_accepte_par_nft(mode):
    texte = af.rendre({**af.lire_config(Path("/absent")), "mode": mode})
    r = subprocess.run(["unshare", "-rn", "nft", "-c", "-f", "-"], input=texte, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


SONDE = textwrap.dedent('''
    import socket, sys
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); srv.bind(("192.0.2.1", 5300)); srv.settimeout(0.02)
    recus = 0
    for i in range(400):                                   # 400 NOUVEAUX flux UDP (port source différent) d'une même source publique
        c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); c.bind(("198.51.100.7", 20000 + i))
        c.sendto(b"x", ("192.0.2.1", 5300)); c.close()
        try:
            srv.recvfrom(16); recus += 1
        except OSError:
            pass
    print(recus)
''')


def _essai_udp(tmp_path, mode):
    cfg = tmp_path / "antiflood.toml"
    cfg.write_text(f'mode = "{mode}"\n[seuils]\nudp_nouveaux_par_s = 10\nudp_nouveaux_rafale = 20\n', encoding="utf-8")
    (tmp_path / "sonde.py").write_text(SONDE, encoding="utf-8")
    script = f"""set -e
ip link set lo up
ip addr add 192.0.2.1/32 dev lo
ip addr add 198.51.100.7/32 dev lo
export SECUBOX_ANTIFLOOD_CONFIG={cfg} SECUBOX_ANTIFLOOD_RENDU={tmp_path}/rendu.nft SECUBOX_ANTIFLOOD_AUDIT={tmp_path}/audit.log
touch {tmp_path}/audit.log
python3 {OUTIL} appliquer >/dev/null
for motif in 'iif "lo" accept' 'fib saddr type local accept'; do
  nft delete rule inet secubox_antiflood input handle $(nft -a list chain inet secubox_antiflood input | grep -F "$motif" | awk '{{print $NF}}')
done
python3 {tmp_path}/sonde.py
python3 {OUTIL} etat
"""
    r = subprocess.run(["unshare", "-rn", "bash", "-c", script], capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stderr
    recus, _, reste = r.stdout.partition("\n")
    return int(recus), json.loads(reste), (tmp_path / "audit.log").read_text(encoding="utf-8")


@isole
def test_observe_compte_sans_jeter(tmp_path):
    recus, etat, audit = _essai_udp(tmp_path, "observe")
    assert recus == 400                                        # rien n'est jeté
    assert etat["compteurs"]["udp_exces"] > 300 and etat["compteurs"]["jetes"] == 0
    assert etat["table_chargee"] and '"action": "applique", "mode": "observe"' in audit


@isole
def test_enforce_jette_l_exces(tmp_path):
    recus, etat, audit = _essai_udp(tmp_path, "enforce")
    assert 15 <= recus <= 200                                  # la rafale, plus 10 par seconde tant que dure la sonde ; le reste est jeté
    assert etat["compteurs"]["jetes"] == 400 - recus and '"mode": "enforce"' in audit


@isole
def test_configuration_refusee_ne_change_rien(tmp_path):
    cfg = tmp_path / "antiflood.toml"
    cfg.write_text('mode = "observe"\n', encoding="utf-8")
    env = f"export SECUBOX_ANTIFLOOD_CONFIG={cfg} SECUBOX_ANTIFLOOD_RENDU={tmp_path}/rendu.nft SECUBOX_ANTIFLOOD_AUDIT={tmp_path}/audit.log\n"
    script = env + f"""touch {tmp_path}/audit.log
python3 {OUTIL} appliquer >/dev/null
avant=$(nft list table inet secubox_antiflood | md5sum)
echo 'mode = "nimporte"' > {cfg}
python3 {OUTIL} appliquer 2>/dev/null; echo rc=$?
[ "$avant" = "$(nft list table inet secubox_antiflood | md5sum)" ] && echo inchangee
echo 'mode = "off"' > {cfg}
python3 {OUTIL} appliquer >/dev/null
nft list table inet secubox_antiflood >/dev/null 2>&1 || echo retiree
"""
    r = subprocess.run(["unshare", "-rn", "bash", "-c", script], capture_output=True, text=True, timeout=60)
    assert r.stdout.split() == ["rc=2", "inchangee", "retiree"], r.stdout + r.stderr
    assert not (tmp_path / "rendu.nft").exists()


@isole
def test_retour_arriere_si_le_chargement_echoue(tmp_path):
    """`nft -c` accepte, `nft -f` refuse (faux nft dans le PATH) : le fichier et la table d'avant reviennent."""
    cfg, rendu = tmp_path / "antiflood.toml", tmp_path / "rendu.nft"
    faux = tmp_path / "bin"
    faux.mkdir()
    (faux / "nft").write_text('#!/bin/sh\n[ "$1" = "-f" ] && [ -n "$CASSER" ] && exit 1\nexec /usr/sbin/nft "$@"\n')
    (faux / "nft").chmod(0o755)
    script = f"""export SECUBOX_ANTIFLOOD_CONFIG={cfg} SECUBOX_ANTIFLOOD_RENDU={rendu} SECUBOX_ANTIFLOOD_AUDIT={tmp_path}/audit.log
export PATH={faux}:$PATH
touch {tmp_path}/audit.log
echo 'mode = "observe"' > {cfg}
python3 {OUTIL} appliquer >/dev/null
avant=$(md5sum < {rendu})
echo 'mode = "enforce"' > {cfg}
CASSER=1 python3 {OUTIL} appliquer 2>/dev/null; echo rc=$?
[ "$avant" = "$(md5sum < {rendu})" ] && echo fichier_restaure
nft list chain inet secubox_antiflood verdict | grep -q drop || echo table_en_observation
python3 {OUTIL} appliquer | grep -q "déjà à jour" && echo idempotent
"""
    r = subprocess.run(["unshare", "-rn", "bash", "-c", script], capture_output=True, text=True, timeout=60)
    assert r.stdout.split() == ["rc=4", "fichier_restaure", "table_en_observation"], r.stdout + r.stderr
    assert '"action": "echec"' in (tmp_path / "audit.log").read_text()


def test_paquet_installe_et_retire_proprement():
    racine = RACINE / "debian"
    postinst, postrm = (racine / "postinst").read_text(), (racine / "postrm").read_text()
    assert "/usr/sbin/secubox-antiflood appliquer ||" in postinst          # un échec n'arrête jamais l'installation
    assert "nft delete table inet secubox_antiflood" in postrm             # en enforce, rien ne reste dans le noyau
    assert "secubox-antiflood.nft.tmp" in postrm
