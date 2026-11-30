# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Limite SYN PAR SOURCE (#4091, constats B1, B2, A6).

Les essais de trafic tournent dans un espace de noms réseau jetable (`unshare -rn`) : le pare-feu de la machine qui lance
les tests n'est jamais touché. Sans `unshare` ni `nft`, ils sont sautés ; les contrôles de texte restent.
"""
import re
import shutil
import subprocess
import textwrap
from pathlib import Path

import pytest

RACINE = Path(__file__).resolve().parents[1]
NFT = RACINE / "config" / "secubox-waf-ratelimit.nft"
UNITE = RACINE / "systemd" / "secubox-waf-ratelimit.service"

SONDE = textwrap.dedent('''
    import socket, sys, threading
    fam = socket.AF_INET6 if sys.argv[1] == "6" else socket.AF_INET
    cible = "2001:db8:1::1" if fam == socket.AF_INET6 else "127.0.0.1"
    srv = socket.socket(fam); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((cible, 80)); srv.listen(1024)
    def accepte():
        while True:
            try:
                c, _ = srv.accept(); c.close()
            except OSError:
                return
    threading.Thread(target=accepte, daemon=True).start()
    def essai(src, delai):
        s = socket.socket(fam); s.settimeout(delai)
        try:
            s.bind((src, 0)); s.connect((cible, 80)); return True
        except OSError:
            return False
        finally:
            s.close()
    def source(i):
        if sys.argv[2] == "seule":
            return "2001:db8:2::2" if fam == socket.AF_INET6 else "127.0.0.2"
        return f"2001:db8:{16 + i:x}::1" if fam == socket.AF_INET6 else f"127.0.{1 + i // 250}.{1 + i % 250}"
    visiteur = "2001:db8:3::3" if fam == socket.AF_INET6 else "127.0.0.3"
    n = int(sys.argv[3]); ko_flood = ko_visiteur = 0
    for i in range(n):
        ko_flood += not essai(source(i), 0.05)
        if i >= n // 3 and i % 10 == 0:
            ko_visiteur += not essai(visiteur, 1.0)
    print(ko_flood, ko_visiteur)
''')

PREPARE = textwrap.dedent('''
    set -e
    ip link set lo up
    ip -6 addr add 2001:db8:1::1/64 dev lo nodad
    ip -6 addr add 2001:db8:2::2/64 dev lo nodad
    ip -6 addr add 2001:db8:3::3/64 dev lo nodad
    for i in $(seq 16 215); do ip -6 addr add 2001:db8:$(printf %x $i)::1/64 dev lo nodad; done
''')

# Exemptions retirées pour l'essai : dans l'espace de noms, toutes les adresses sont locales et sur la boucle.
EXEMPTIONS = ("@whitelist_v4 accept", "fe80::/10", 'iif "lo" accept', "fib saddr type local accept")

isole = pytest.mark.skipif(
    not (shutil.which("unshare") and shutil.which("nft"))
    or subprocess.run(["unshare", "-rn", "nft", "list", "ruleset"], capture_output=True).returncode != 0,
    reason="espace de noms réseau ou nft indisponible")


def _jouer(tmp_path, famille, mode, n):
    """Charge la table SANS ses exemptions (boucle locale, plages privées) et lance la sonde ; rend (ko_flood, ko_visiteur, bannis)."""
    regles = "\n".join(ln for ln in NFT.read_text(encoding="utf-8").splitlines()
                       if not any(m in ln for m in EXEMPTIONS))
    (tmp_path / "t.nft").write_text(regles + "\n", encoding="utf-8")
    (tmp_path / "sonde.py").write_text(SONDE, encoding="utf-8")
    s = f"offenders_v{famille}"
    script = PREPARE + f"nft -f {tmp_path}/t.nft\npython3 {tmp_path}/sonde.py {famille} {mode} {n}\n" \
        f"nft list set inet secubox_waf_ratelimit {s} | tr ',' '\\n' | grep -c expires || true\n"
    r = subprocess.run(["unshare", "-rn", "bash", "-c", script], capture_output=True, text=True, timeout=180)
    assert r.returncode == 0, r.stderr
    lignes = r.stdout.strip().splitlines()
    ko_flood, ko_visiteur = map(int, lignes[-2].split())
    return ko_flood, ko_visiteur, int(lignes[-1])


@isole
def test_syntaxe_valide():
    r = subprocess.run(["unshare", "-rn", "nft", "-c", "-f", str(NFT)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


@isole
@pytest.mark.parametrize("famille,n", [("4", 300), ("6", 200)])
def test_flood_reparti_ne_bannit_pas_le_visiteur(tmp_path, famille, n):
    """Une connexion par adresse : personne ne dépasse SON seau. Avant #4091 le visiteur échouait 19 fois sur 20 et était banni."""
    ko_flood, ko_visiteur, bannis = _jouer(tmp_path, famille, "reparti", n)
    assert (ko_flood, ko_visiteur, bannis) == (0, 0, 0)


@isole
@pytest.mark.parametrize("famille", ["4", "6"])
def test_source_qui_inonde_est_bannie_seule(tmp_path, famille):
    ko_flood, ko_visiteur, bannis = _jouer(tmp_path, famille, "seule", 300)
    assert ko_flood > 150 and ko_visiteur == 0 and bannis == 1


def test_aucune_limite_globale_ni_adresse_dans_le_fichier():
    actif = "\n".join(ln for ln in NFT.read_text(encoding="utf-8").splitlines() if not ln.lstrip().startswith("#"))
    assert re.search(r"update @syn_v4 \{ ip saddr limit rate over", actif)
    assert re.search(r"update @syn_v6 \{ ip6 saddr & ffff:ffff:ffff:ffff:: limit rate over", actif)
    assert re.search(r"add @offenders_v6 \{ ip6 saddr & ffff:ffff:ffff:ffff:: timeout", actif)
    assert re.search(r"ip6 saddr & ffff:ffff:ffff:ffff:: @offenders_v6 tcp dport \{ 80, 443 \} counter drop", actif)
    # relecture : un ban ne jette que 80/443 (avant : DNS, voisinage, PMTU et réponses aux connexions de la box)
    assert re.search(r"ip saddr @offenders_v4 tcp dport \{ 80, 443 \} counter drop", actif)
    for exempt in ('iif "lo" accept', "fib saddr type local accept", "ip6 saddr @confiance_v6 accept"):
        assert exempt in actif
    for ligne in actif.splitlines():                       # toute limite est tenue par un set, jamais nue
        if "limit rate over" in ligne:
            assert "update @" in ligne, ligne
    assert not re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b(?!/)", NFT.read_text(encoding="utf-8")), "adresse en clair dans le fichier"


def test_unite_reposee_avec_nftables():
    """A6 : un rechargement de nftables (`flush ruleset`) efface la table ; l'unité doit la reposer."""
    u = UNITE.read_text(encoding="utf-8")
    assert re.search(r"^PartOf=nftables\.service$", u, re.M)
    assert re.search(r"^ReloadPropagatedFrom=nftables\.service$", u, re.M)
    assert re.search(r"^ExecReload=/usr/sbin/nft -f /etc/secubox/secubox-waf-ratelimit\.nft$", u, re.M)


@isole
def test_source_exemptee_n_est_jamais_bannie(tmp_path):
    """Le LAN IPv6 en adresses publiques (préfixe connecté) inonde : jamais banni (relecture #4091)."""
    regles = "\n".join(ln for ln in NFT.read_text(encoding="utf-8").splitlines() if not any(m in ln for m in EXEMPTIONS))
    (tmp_path / "t.nft").write_text(regles + "\n", encoding="utf-8")
    (tmp_path / "sonde.py").write_text(SONDE, encoding="utf-8")
    script = PREPARE + f"nft -f {tmp_path}/t.nft\nnft add element inet secubox_waf_ratelimit confiance_v6 '{{ 2001:db8:2::/64 }}'\n" \
        f"python3 {tmp_path}/sonde.py 6 seule 300\nnft list set inet secubox_waf_ratelimit offenders_v6 | tr ',' '\\n' | grep -c expires || true\n"
    r = subprocess.run(["unshare", "-rn", "bash", "-c", script], capture_output=True, text=True, timeout=180)
    lignes = r.stdout.strip().splitlines()
    assert lignes[-2].split()[0] == "0" and lignes[-1] == "0", r.stdout + r.stderr


def test_confiance_remplie_au_demarrage():
    u = UNITE.read_text(encoding="utf-8")
    assert "ExecStartPost=/usr/sbin/secubox-waf-ratelimit-confiance" in u
    assert re.search(r"^WantedBy=.*\bnftables\.service\b", u, re.M)
    script = (RACINE / "sbin" / "secubox-waf-ratelimit-confiance").read_text(encoding="utf-8")
    assert "proto kernel" in script and "fe80" in script and "exit 0" in script
