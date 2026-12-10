# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

import os
import ipaddress
import re
import subprocess
from pathlib import Path

PKG = Path(__file__).resolve().parents[1]
PREP = PKG / "sbin" / "secubox-devicelab-prep"
NFT = PKG / "nft" / "secubox-devicelab.nft"
SD = PKG / "systemd"


def test_nft_forward_drop_sans_masquerade():
    t = NFT.read_text()
    assert "hook forward" in t and "policy drop" in t
    assert "masquerade" not in t and "snat" not in t
    assert "flush ruleset" not in t
    assert "table inet secubox_devicelab" in t
    assert "10.101" not in t and "br-banc" not in t and "secubox_sas_banc" not in t


def test_nft_redirige_vers_le_puits_devicelab():
    t = NFT.read_text()
    for cible in ("10.102.0.1:15353", "10.102.0.1:18080", "10.102.0.1:18443", "10.102.0.1:12121",
                  "10.102.0.1:16969", "10.102.0.1:19999"):
        assert f"dnat ip to {cible}" in t
    assert 'oifname "br-devlab" ip daddr != 10.102.0.0/24 counter drop' in t
    # une seule table touchée : delete uniquement la sienne
    assert re.findall(r"^delete table (.+)$", t, re.M) == ["inet secubox_devicelab"]


def test_nft_syntaxe_si_disponible(tmp_path):
    r = _nft_c(_substitue(tmp_path))  # sans root : espace de noms utilisateur, jamais sudo ; skip explicite sinon
    assert r.returncode == 0, r.stderr


def test_puits_service_adresse_dediee():
    s = (SD / "secubox-devicelab-puits.service").read_text()
    assert "sbx-banc-puits" in s and "-adresse 10.102.0.1" in s
    assert "-run /run/secubox-devicelab" in s and "-etat /data/devicelab" in s
    actif = "\n".join(l for l in s.splitlines() if not l.lstrip().startswith("#"))
    assert "secubox-sas-banc" not in actif and "10.101" not in actif  # jamais les chemins ni le réseau du banc
    assert "User=secubox-devicelab" in s and "AppArmorProfile=secubox-devicelab-puits" in s
    assert "IPAddressAllow=10.102.0.0/24 127.0.0.1/32" in s
    assert "RuntimeDirectory=secubox-devicelab\n" in s and "RuntimeDirectory=secubox\n" not in s
    assert "Requires=secubox-devicelab-prep.service" in s and "BindsTo=secubox-devicelab-prep.service" in s
    assert "ExecStopPost=/bin/rm -f /run/secubox-devicelab/puits-pret" in s


def test_prep_service():
    s = (SD / "secubox-devicelab-prep.service").read_text()
    assert "Type=oneshot" in s and "PartOf=nftables.service" in s and "ReloadPropagatedFrom=nftables.service" in s
    assert "ExecStart=/usr/sbin/secubox-devicelab-prep --reseau" in s


def test_apparmor_profil_devicelab():
    p = (PKG / "apparmor" / "secubox-devicelab-puits").read_text()
    assert "profile secubox-devicelab-puits {" in p  # sans attachement : le binaire est celui du banc
    assert "/run/secubox-devicelab/puits-pret rw" in p and "/data/devicelab/passages/** rw" in p
    assert "secubox-sas-banc" not in "\n".join(l for l in p.splitlines() if not l.startswith("#"))
    assert "deny /** x" in p


def _essai(racine, *args, path=None):
    env = dict(os.environ)
    if path is not None:
        env["PATH"] = path
    return subprocess.run([str(PREP), *args, "--essai", str(racine)], capture_output=True, text=True, env=env)


def _arbre(racine):
    return sorted((str(p.relative_to(racine)), p.stat().st_mode, p.read_bytes() if p.is_file() else b"")
                  for p in racine.rglob("*"))


def test_prep_essai_pose_larbre_sans_toucher_au_systeme(tmp_path):
    faux = tmp_path / "faux"
    faux.mkdir()
    for n in ("nft", "ip", "sysctl", "systemctl"):
        f = faux / n
        f.write_text(f"#!/bin/sh\necho appel {n} >> {tmp_path}/appels\nexit 99\n")
        f.chmod(0o755)
    racine = tmp_path / "r"
    racine.mkdir()
    # PATH de l essai conservé : tout appel à nft, ip, sysctl ou systemctl échouerait (99) et laisserait une trace
    r1 = _essai(racine, path=f"{faux}:{os.environ['PATH']}")
    assert r1.returncode == 0, r1.stderr
    assert not (tmp_path / "appels").exists()
    plan = (racine / "run/secubox-devicelab-prep/plan").read_text()
    for ligne in ("table=inet secubox_devicelab", "pont=br-devlab", "adresse=10.102.0.1/24",
                  "net.ipv6.conf.br-devlab.disable_ipv6=1"):
        assert ligne in plan
    avant = _arbre(racine)
    r2 = _essai(racine)
    assert r2.returncode == 0 and _arbre(racine) == avant


def test_prep_options(tmp_path):
    assert subprocess.run([str(PREP), "--bidon"], capture_output=True).returncode == 2
    r = _essai(tmp_path, "--suppression")
    assert r.returncode == 0 and not (tmp_path / "run").exists()


def test_prep_syntaxe_sh():
    assert subprocess.run(["sh", "-n", str(PREP)]).returncode == 0
    t = PREP.read_text()
    assert t.startswith("#!/bin/sh\n") and "set -eu" in t
    assert "br-banc" not in t and "10.101" not in t


def test_nft_entree_accepte_le_retour_de_la_connexion_attaquante():
    """Le rejeu connecte l'attaquant (hôte) vers la victime :23 ; le SYN-ACK de la victime (dport éphémère) doit
    revenir, sinon le handshake reste en SYN_RECV et le rejeu échoue (cible_injoignable). On accepte UNIQUEMENT le
    retour conntrack (flux initié par l'hôte) ; une connexion NEUVE victime→hôte reste jetée (pas d'évasion)."""
    t = NFT.read_text()
    chain = t.split("chain entree", 1)[1].split("chain", 1)[0]
    assert "ct state established,related accept" in chain
    # l'acceptation du retour est AVANT le drop final du pont
    assert chain.index("ct state established,related accept") < chain.rindex("counter drop")
    # pas d'acceptation d'un état « new » généralisé depuis le pont vers l'hôte
    assert "ct state new accept" not in t


# --- Lot 2 (#4650) : canal C2 séparé, compteurs nommés, quota de la sortie Tor 9059 ---------------------------------

def _chaine(nom):
    return NFT.read_text().split(f"chain {nom} {{", 1)[1].split("\n\t}", 1)[0]


def _substitue(tmp_path):
    """Le nom de l'utilisateur n'existe pas hors de la box : nft le résout au contrôle ; on le remplace par l'uid 0."""
    f = tmp_path / "devicelab.nft"
    f.write_text(NFT.read_text().replace('meta skuid "secubox-devicelab"', "meta skuid 0"))
    return f


def _nft_c(fichier):
    """nft -c dans un espace de noms utilisateur+réseau vierge (aucun droit, aucun effet sur l'hôte)."""
    import shutil
    import pytest
    if not shutil.which("nft") or not shutil.which("unshare"):
        pytest.skip("nft ou unshare absent : contrôle nft -c NON lancé")
    r = subprocess.run(["unshare", "-rn", "nft", "-c", "-f", str(fichier)], capture_output=True, text=True)
    if "unshare" in r.stderr and ("Operation not permitted" in r.stderr or "Permission" in r.stderr):
        pytest.skip(f"espace de noms utilisateur refusé : contrôle nft -c NON lancé ({r.stderr.strip()})")
    return r


def test_nft_valide_et_jeu_c2_canal_vide_livre(tmp_path):
    t = NFT.read_text()
    bloc = re.search(r"set c2_canal \{(.*?)\}", t, re.S)
    assert bloc, "jeu c2_canal absent"
    assert "type ipv4_addr . inet_service" in bloc.group(1)
    assert "size 1" in bloc.group(1)            # une entrée au plus
    assert "elements" not in bloc.group(1)      # livré vide
    r = _nft_c(_substitue(tmp_path))
    assert r.returncode == 0, r.stderr


def test_regle_canal_avant_redirection_generique():
    lignes = [l.strip() for l in _chaine("redirection").splitlines()]
    canal = [i for i, l in enumerate(lignes) if "@c2_canal" in l]
    assert len(canal) == 1
    assert "dnat ip to 10.102.0.1:19998" in lignes[canal[0]]
    assert 'iifname "br-devlab" ip saddr 10.102.0.0/24' in lignes[canal[0]]
    assert "ip daddr . tcp dport @c2_canal" in lignes[canal[0]]
    generique = lignes.index('iifname "br-devlab" ip saddr 10.102.0.0/24 meta l4proto tcp dnat ip to 10.102.0.1:19999')
    assert canal[0] < generique
    # et avant toute redirection par port (un C2 sur 80/443/21/53 ne part pas au puits ordinaire)
    assert all("dnat" not in l for l in lignes[:canal[0]])
    # 19998 accepté en entrée depuis le pont, en TCP seulement
    entree = _chaine("entree")
    assert "tcp dport { 12121, 15353, 18080, 18443, 19998, 19999 } accept" in entree
    assert "19998" not in entree.split("udp dport", 1)[1].split("\n", 1)[0]


def compteurs_du_fichier():
    t = NFT.read_text()
    declares = set(re.findall(r"^\s*counter (\w+) \{", t, re.M))
    utilises = set(re.findall(r'counter name "(\w+)"', t))
    assert utilises <= declares
    return declares & utilises


def test_compteurs_nommes_presents():
    assert {"devlab_forward_sortant", "devlab_hors_pont", "devlab_tor_c2"} <= compteurs_du_fichier()
    assert 'iifname "br-devlab" counter name "devlab_forward_sortant" drop' in _chaine("forward")


def test_quota_sur_sortie_tor_9059():
    sortie = [l.strip() for l in _chaine("sortie").splitlines() if l.strip() and not l.strip().startswith("#")]
    tor = [i for i, l in enumerate(sortie) if "tcp dport 9059" in l]
    assert len(tor) == 2  # compté + borné, puis accepté sous le quota
    assert sortie[tor[1]] == 'meta skuid "secubox-devicelab" ip daddr 127.0.0.1 tcp dport 9059 accept'
    l = sortie[tor[0]]
    assert l.startswith('meta skuid "secubox-devicelab" ip daddr 127.0.0.1 tcp dport 9059')
    assert 'counter name "devlab_tor_c2"' in l
    assert re.search(r'quota name "devlab_quota_tor" drop$', l)
    # quota NOMMÉ (remis à zéro par prep et à chaque armement) : 2 Mio sur les seuls octets sortants vers 9059
    assert re.search(r"^\s*quota devlab_quota_tor \{\s*over 2097152 bytes\s*\}", NFT.read_text(), re.M)
    assert "quota over" not in NFT.read_text()
    # toute autre sortie de l'utilisateur hors pont et boucle locale : jetée et comptée, APRÈS la règle Tor
    hors = [i for i, l in enumerate(sortie) if 'counter name "devlab_hors_pont" drop' in l]
    assert len(hors) == 2 and min(hors) > tor[0]  # adresses non publiques (#4655), puis tout le reste
    assert all(sortie[i].startswith('meta skuid "secubox-devicelab"') for i in hors)


def test_drop_in_tor_9059():
    c = (PKG / "tor" / "10-secubox-devicelab.conf").read_text()
    assert c.startswith("# SPDX-License-Identifier: LicenseRef-CMSD-1.0")
    actif = [l for l in c.splitlines() if l.strip() and not l.startswith("#")]
    assert actif == ["SocksPort 127.0.0.1:9059 IsolateDestAddr"]


def test_prep_vide_le_canal_et_remet_les_compteurs():
    t = PREP.read_text()
    charge = t.index('nft -f "$NFT"')
    assert t.index('nft -c -f "$NFT"') < charge
    assert t.index('nft flush set "$TABLE" c2_canal') > charge
    assert t.index('nft reset counters table "$TABLE"') > charge


def test_prep_essai_plan_c2(tmp_path):
    r = _essai(tmp_path)
    assert r.returncode == 0, r.stderr
    plan = (tmp_path / "run/secubox-devicelab-prep/plan").read_text()
    assert "jeu=c2_canal vide" in plan and "compteurs=remis_a_zero" in plan


def _sortie_utilisateur():
    return [l.strip() for l in _chaine("sortie").splitlines()
            if l.strip().startswith('meta skuid "secubox-devicelab"')]


def _ports(expr):
    """Ensemble de ports nft (`53`, `{ 21, 80, 1024-65535 }`) → prédicat."""
    morceaux = [x.strip() for x in expr.strip("{} ").split(",")]
    def ok(port):
        for x in morceaux:
            a, _, b = x.partition("-")
            if int(a) <= port <= int(b or a):
                return True
        return False
    return ok


def _verdict_utilisateur(daddr, dport, oif, proto="tcp"):
    """Évalue (à la main, dans l'ordre) les règles skuid de la chaîne sortie pour un paquet de l'utilisateur."""
    ip = ipaddress.IPv4Address(daddr)
    for l in _sortie_utilisateur():
        m = l[len('meta skuid "secubox-devicelab" '):]
        d = re.search(r"ip daddr (\{[^}]*\}|\S+)", m)
        if d and not any(ip in ipaddress.IPv4Network(x.strip()) for x in d.group(1).strip("{} ").split(",")):
            continue
        p = re.search(r"(tcp|udp|th) dport (\{[^}]*\}|\S+)", m)
        if p and (p.group(1) not in (proto, "th") or not _ports(p.group(2))(dport)):
            continue
        o = re.search(r'oifname "([\w-]+)"', m)
        if o and o.group(1) != oif:
            continue
        if "oifname {" in m:
            raise AssertionError("ensemble d'interfaces : la boucle locale ne doit plus être ouverte en bloc")
        if "quota name" in m:
            continue  # sous le quota, la règle ne joue pas ; la suivante décide
        return m.rsplit(" ", 1)[1], m
    return "accept", "politique"


def test_boucle_locale_fermee_sauf_tor_9059_et_dns():
    for port in (9058, 9050, 8085, 22):
        v, regle = _verdict_utilisateur("127.0.0.1", port, "lo")
        assert v == "drop" and "devlab_hors_pont" in regle, port
    assert _verdict_utilisateur("127.0.0.1", 9059, "lo")[0] == "accept"
    assert _verdict_utilisateur("127.0.0.1", 53, "lo")[0] == "accept"  # résolution du relais des charges (#4655)
    assert _verdict_utilisateur("127.0.0.1", 53, "lo", "udp")[0] == "accept"
    assert _verdict_utilisateur("10.102.0.5", 23, "br-devlab")[0] == "accept"


def test_relais_des_charges_public_seulement_4655():
    for port in (80, 443, 8080, 21, 52039):
        v, regle = _verdict_utilisateur("119.187.230.195", port, "eth2")
        assert v == "accept" and "devlab_relais_charges" in regle, port
    assert "devlab_relais_charges" in _verdict_utilisateur("1.2.3.4", 69, "eth2", "udp")[1]
    for port in (22, 25, 53, 445):  # bas ports hors relais : jetés et comptés
        v, regle = _verdict_utilisateur("1.2.3.4", port, "eth2")
        assert v == "drop" and "devlab_hors_pont" in regle, port
    for ip in ("192.168.1.1", "10.10.0.8", "172.16.0.1", "100.64.0.1", "169.254.1.1", "224.0.0.1", "127.0.0.2"):
        v, regle = _verdict_utilisateur(ip, 443, "eth2")
        assert v == "drop" and "devlab_hors_pont" in regle, ip
    assert re.search(r"^\s*counter devlab_relais_charges \{\s*\}", NFT.read_text(), re.M)


def test_prep_remet_le_quota_tor():
    t = PREP.read_text()
    assert t.index('nft reset quota "$TABLE" devlab_quota_tor') > t.index('nft -f "$NFT"')
    assert "quota=remis_a_zero" in (lambda r: r)(t)
    assert "$TABLE c2_canal" not in t and 'nft flush set "$TABLE" c2_canal' in t
