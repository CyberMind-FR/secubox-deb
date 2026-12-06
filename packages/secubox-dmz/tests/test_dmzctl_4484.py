# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""secubox-dmzctl (#4484) : réglage validé, rendu nftables, application, noms à la demande. Racine substituée,
aucune commande système réelle (SBX_DMZ_ESSAI hors root)."""
import importlib.machinery
import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

CTL = Path(__file__).resolve().parents[1] / "sbin" / "secubox-dmzctl"
MODELE = Path(__file__).resolve().parents[1] / "conf" / "dmz-redirections.toml"

pytestmark = pytest.mark.skipif(os.geteuid() == 0, reason="la racine substituée n'est honorée que hors root")


def _module(racine):
    os.environ["SBX_DMZ_ESSAI"] = str(racine)
    chargeur = importlib.machinery.SourceFileLoader("dmzctl_essai", str(CTL))
    spec = importlib.util.spec_from_loader("dmzctl_essai", chargeur)
    m = importlib.util.module_from_spec(spec)
    chargeur.exec_module(m)
    return m


def _racine(tmp_path, actif=True, mode="observation", extra=""):
    conf = MODELE.read_text(encoding="utf-8").replace("\nactif = false", f"\nactif = {str(actif).lower()}", 1)
    conf = conf.replace('mode = "observation"', f'mode = "{mode}"').replace("sonde_publique = true", "sonde_publique = false")
    (tmp_path / "etc/secubox").mkdir(parents=True)
    (tmp_path / "etc/secubox/dmz-redirections.toml").write_text(conf + extra, encoding="utf-8")
    (tmp_path / "etc/secubox/haproxy.toml").write_text("[main]\nmode = \"native\"\n")
    return tmp_path


def _lancer(tmp_path, verbe, **sorties):
    env = dict(os.environ, SBX_DMZ_ESSAI=str(tmp_path), SBX_DMZ_CMD=str(tmp_path / "cmd.log"))
    for nom, valeur in sorties.items():
        env["SBX_DMZ_SORTIE_" + nom.upper()] = valeur
    return subprocess.run([sys.executable, "-I", str(CTL), verbe], env=env, capture_output=True, text=True, timeout=60)


def _cmds(tmp_path):
    f = tmp_path / "cmd.log"
    return [json.loads(x) for x in f.read_text().splitlines()] if f.exists() else []


def test_modele_valide_et_inactif(tmp_path):
    m = _module(_racine(tmp_path, actif=False))
    r = m.charger_reglage()
    assert r["actif"] is False and r["mode"] == "observation"
    assert [x["id"] for x in r["redirections"]] == ["web-lgm2", "web-8080", "courrier-lgm2"]
    assert r["redirections"][0]["domaines"] == ["lgm.kerma.eu"]


@pytest.mark.parametrize("bloc, attendu", [
    ('[[redirection]]\nid = "ssh"\ntype = "dnat"\nports = [22]\ndestination = "10.6.2.41"\n', "réservé"),
    ('[[redirection]]\nid = "x"\ntype = "dnat"\nports = [25]\ndestination = "10.6.2.9"\n', "déjà pris"),
    ('[[redirection]]\nid = "y"\ntype = "dnat"\nports = [2525]\ndestination = "8.8.8.8"\n', "adresse privée"),
    ('[[redirection]]\nid = "z"\ntype = "dnat"\nports = [2526]\ndestination = "10.6.2.41; drop"\n', "IPv4 invalide"),
    ('[[redirection]]\nid = "w2"\ntype = "web"\ndestination = "10.6.2.42"\n', "une seule entrée web"),
    ('[[redirection]]\nid = "p"\ntype = "http_port"\nport = 8404\ndestination = "10.6.2.30"\n', "réservé"),
])
def test_reglages_refuses(tmp_path, bloc, attendu):
    m = _module(_racine(tmp_path, extra="\n" + bloc))
    with pytest.raises(m.Erreur, match=attendu):
        m.charger_reglage()


def test_domaine_invalide_refuse(tmp_path):
    racine = _racine(tmp_path)
    p = racine / "etc/secubox/dmz-redirections.toml"
    p.write_text(p.read_text().replace('["lgm.kerma.eu"]', '["lgm.kerma.eu\\"; x"]'))
    m = _module(racine)
    with pytest.raises(m.Erreur, match="domaines"):
        m.charger_reglage()


def test_rendu_nft_observation(tmp_path):
    m = _module(_racine(tmp_path))
    nft = m.rendu_nft(m.charger_reglage(), au_demarrage=True)
    # DNAT restreint : interface WAN ET adresse locale (un DNAT nu capturerait le sortant).
    assert ('iifname "eth2" fib daddr type local meta nfproto ipv4 tcp dport { 25, 465, 993, 995, 4190 } counter '
            'dnat ip to 10.6.2.41 comment "dmz:courrier-lgm2"') in nft
    assert "type nat hook prerouting priority -150;" in nft          # avant les leurres d'authwatch (-120)
    assert 'oifname "eth2" ct status dnat ip daddr 10.6.2.41' in nft and "masquerade" in nft
    assert 'iifname "eth2" tcp dport 8080 accept comment "dmz:web-8080"' in nft
    assert 'insert rule inet filter input jump dmz_entree comment "secubox-dmz"' in nft
    assert 'ip saddr 10.6.2.1 tcp dport != { 80, 443, 8080 } ct state new counter drop' in nft
    # Observation : on note, on ne coupe ni ne bannit.
    for ligne in nft.splitlines():
        if "@debit_" in ligne:
            assert "add @observes4" in ligne and "drop" not in ligne, ligne
        assert "@bans4 counter drop" not in ligne
    assert "jump dmz_entree" not in m.rendu_nft(m.charger_reglage(), au_demarrage=False)


def test_rendu_nft_protection(tmp_path):
    m = _module(_racine(tmp_path, mode="protection"))
    nft = m.rendu_nft(m.charger_reglage(), au_demarrage=False)
    assert "ip saddr @bans4 counter drop" in nft
    assert "limit rate over 30/minute burst 10 packets } add @bans4 { ip saddr } counter drop" in nft
    assert "timeout 3600s" in nft


def test_appliquer_pose_routes_garde_et_frontal(tmp_path):
    racine = _racine(tmp_path)
    p = _lancer(racine, "appliquer", postconf="all")
    assert p.returncode == 0, p.stderr
    routes = json.loads((racine / "etc/secubox/waf/haproxy-routes.json").read_text())
    assert routes == {"dmz-web-8080.secubox.invalid": ["10.6.2.30", 8080]}
    cfgd = (racine / "etc/haproxy/cfg.d/40-secubox-dmz.cfg").read_text()
    assert "bind *:8080" in cfgd and "set-header Host dmz-web-8080.secubox.invalid" in cfgd
    # Garde publique posée, vide tant qu'aucun nom n'est servi (lgm.kerma.eu attend son certificat).
    assert (racine / "etc/haproxy/hotes-dmz.lst").read_text() == ""
    assert (racine / "etc/haproxy/passerelles-dmz.lst").read_text() == "10.6.2.1\n"
    cmds = _cmds(racine)
    assert ["nft", "-c", "-f", str(racine / "etc/nftables.conf")] in cmds
    assert ["postconf", "-e", "inet_interfaces = loopback-only"] in cmds
    assert ["haproxyctl", "generate"] in cmds and ["haproxyctl", "reload"] in cmds
    audit = [json.loads(x) for x in (racine / "var/log/secubox/audit.log").read_text().splitlines()]
    assert {"postfix_local", "dmz_applique"} <= {a["evenement"] for a in audit}


def test_inactif_ne_pose_rien(tmp_path):
    racine = _racine(tmp_path, actif=False)
    p = _lancer(racine, "appliquer")
    assert p.returncode == 0, p.stderr
    assert not (racine / "etc/nftables.d/secubox-dmz.nft").exists()
    assert not (racine / "etc/haproxy/cfg.d/40-secubox-dmz.cfg").exists()


def test_domaines_dns_conforme_servi(tmp_path):
    racine = _racine(tmp_path)
    journal = ('gk1 haproxy[1]: 203.0.113.9:4000 [06/Dec/2026:15:00:00.000] https-in~ https-in/<NOSRV> 0/-1/-1/-1/0 403 '
               '200 - - PR-- 1/1/0/0/0 0/0 {autre.exemple.fr} "GET / HTTP/1.1"\n')
    p = _lancer(racine, "domaines", dig="82.65.224.119\n", journalctl=journal, postconf="loopback-only")
    assert p.returncode == 0, p.stderr
    etat = json.loads((racine / "var/lib/secubox-dmz/etat.json").read_text())
    assert etat["domaines"]["lgm.kerma.eu"]["etat"] == "servi"
    assert etat["domaines"]["autre.exemple.fr"]["source"] == "a-la-demande"
    assert len(etat["emissions"]) == 2
    assert (racine / "etc/haproxy/hotes-dmz.lst").read_text() == "autre.exemple.fr\nlgm.kerma.eu\n"
    routes = json.loads((racine / "etc/secubox/waf/haproxy-routes.json").read_text())
    amonts = json.loads((racine / "etc/secubox/waf/amonts-tls.json").read_text())
    assert routes["lgm.kerma.eu"] == ["10.6.2.41", 443]
    assert amonts["lgm.kerma.eu"] == {"verifier": False, "sni": "lgm.kerma.eu"}
    cmds = _cmds(racine)
    assert any(c[:2] == ["certbot", "certonly"] and "lgm.kerma.eu" in c for c in cmds) or \
        any(c[0].endswith("secubox-certbot") and "lgm.kerma.eu" in c for c in cmds)
    assert ["haproxyctl", "vhost", "add", "lgm.kerma.eu", "sbxwaf_inspector", "true"] in cmds


def test_domaines_dns_ailleurs_refuse_sans_certificat(tmp_path):
    racine = _racine(tmp_path, extra="")
    p = racine / "etc/secubox/dmz-redirections.toml"
    p.write_text(p.read_text().replace('ip_publique = ""', 'ip_publique = "82.65.224.119"'))
    r = _lancer(racine, "domaines", dig="198.51.100.7\n", journalctl="")
    assert r.returncode == 0, r.stderr
    etat = json.loads((racine / "var/lib/secubox-dmz/etat.json").read_text())
    assert etat["domaines"]["lgm.kerma.eu"]["etat"] == "refuse"
    assert "198.51.100.7" in etat["domaines"]["lgm.kerma.eu"]["motif"]
    assert not any("certonly" in c for c in _cmds(racine))


def test_plafond_d_emissions(tmp_path):
    racine = _racine(tmp_path)
    p = racine / "etc/secubox/dmz-redirections.toml"
    p.write_text(p.read_text().replace("emissions_max_jour = 5", "emissions_max_jour = 0"))
    r = _lancer(racine, "domaines", dig="82.65.224.119\n", journalctl="")
    assert r.returncode == 0, r.stderr
    etat = json.loads((racine / "var/lib/secubox-dmz/etat.json").read_text())
    assert "plafond" in etat["domaines"]["lgm.kerma.eu"]["motif"]
    assert not any("certonly" in c for c in _cmds(racine))


def test_suffixes_limitent_l_a_la_demande(tmp_path):
    m = _module(_racine(tmp_path, extra=""))
    r = m.charger_reglage()
    r["certificats"]["suffixes_autorises"] = ["kerma.eu"]
    assert m.autorise_a_la_demande("lgm.kerma.eu", r)
    assert not m.autorise_a_la_demande("evil.example.com", r)
    assert not m.nom_valide("admin.gk1.secubox.local")


def test_jamais_bannis_rendus_et_prioritaires(tmp_path):
    racine = _racine(tmp_path)
    p = racine / "etc/secubox/dmz-redirections.toml"
    p.write_text(p.read_text().replace('ip_publique = ""', 'ip_publique = "82.65.224.119"'))
    m = _module(racine)
    r = m.charger_reglage()
    assert m.exclusions_resolues(r) == ["10.6.2.0/24", "10.10.0.0/24", "82.65.224.119/32", "192.168.1.254/32"] or \
        set(m.exclusions_resolues(r)) == {"10.6.2.0/24", "10.10.0.0/24", "82.65.224.119/32", "192.168.1.254/32", "10.6.2.1/32"}
    nft = m.rendu_nft(r, au_demarrage=False)
    assert "set exclus4 { type ipv4_addr; flags interval; auto-merge; elements = {" in nft
    assert "82.65.224.119/32" in nft and "192.168.1.254/32" in nft
    assert 'ip saddr @exclus4 meta mark set meta mark | 0x00100000' in nft   # meshban et blocs du WAF l'ignorent
    # Le retour des exclus précède toute règle de débit ou de ban, dans chaque chaîne filtrante.
    for chaine in ("chain forward {", "chain input {"):
        bloc = nft.split(chaine, 1)[1].split("\t}", 1)[0]
        lignes = [x.strip() for x in bloc.splitlines() if x.strip() and not x.strip().startswith("type ")]
        assert lignes[0] == "ip saddr @exclus4 return", chaine


def test_purge_des_ensembles_de_ban(tmp_path):
    racine = _racine(tmp_path)
    p = racine / "etc/secubox/dmz-redirections.toml"
    p.write_text(p.read_text().replace('ip_publique = ""', 'ip_publique = "82.65.224.119"'))
    ensembles = {"nftables": [
        {"set": {"family": "inet", "table": "secubox_blacklist", "name": "blacklist_v4", "type": "ipv4_addr",
                 "elem": [{"prefix": {"addr": "82.64.0.0", "len": 14}}, {"prefix": {"addr": "1.10.16.0", "len": 20}}]}},
        {"set": {"family": "inet", "table": "secubox_meshban", "name": "banned", "type": "ipv4_addr",
                 "elem": ["192.168.1.254", "203.0.113.5"]}},
        {"set": {"family": "inet", "table": "secubox_waf_blocs", "name": "blocs4", "type": "ipv4_addr",
                 "elem": [{"elem": {"val": "10.6.2.1", "timeout": 3600}}]}},
        {"set": {"family": "inet", "table": "secubox_waf_ratelimit", "name": "whitelist_v4", "type": "ipv4_addr",
                 "elem": ["10.6.2.1"]}},
    ]}
    env_nft = json.dumps(ensembles)
    m = _module(racine)
    os.environ["SBX_DMZ_SORTIE_NFT"] = env_nft
    os.environ["SBX_DMZ_CMD"] = str(racine / "cmd.log")
    try:
        retraits = m.purger_exclus(m.exclusions_resolues(m.charger_reglage()))
    finally:
        del os.environ["SBX_DMZ_SORTIE_NFT"]
    vus = {(r["table"], r["element"]) for r in retraits}
    assert ("secubox_blacklist", "82.64.0.0/14") in vus          # plage de la liste noire qui couvre l'IP publique
    assert ("secubox_meshban", "192.168.1.254") in vus
    assert ("secubox_waf_blocs", "10.6.2.1") in vus
    assert not any(r["element"] in ("1.10.16.0/20", "203.0.113.5") for r in retraits)
    assert not any(r["ensemble"] == "whitelist_v4" for r in retraits)  # un ensemble de confiance n'est jamais purgé
