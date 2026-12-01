# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4169 — Google, DuckDuckGo, Qwant et Brave sortent par Tor (SocksPort réservé au conteneur), les autres en direct."""
import re
from pathlib import Path

import pytest
import yaml

from sbx_searxng import config as C

COMPOSANT = Path(__file__).resolve().parents[1]
SOCKS = "socks5h://10.100.0.1:9052"


def _settings(cfg, tor):
    return yaml.safe_load(C.rendre_yaml(C.generer_settings(cfg, tor)))


# ── settings.yml ──

def test_defauts_sortie(cfg):
    assert cfg["sortie"] == {"tor": True, "moteurs_tor": ["brave", "duckduckgo", "google", "qwant"],
                             "port_socks": 9052, "delai_moteur": 12.0}


def test_tor_effectif_quatre_moteurs_par_socks5h(cfg):
    d = _settings(cfg, True)
    moteurs = {m["name"]: m for m in d["engines"]}
    for m in ("google", "duckduckgo", "qwant", "brave"):
        assert moteurs[m] == {"name": m, "proxies": {"all://": SOCKS}, "timeout": 12.0}
    assert "bing" not in moteurs                                       # Bing : en direct, réglage par défaut
    assert moteurs["ahmia"] == {"name": "ahmia", "disabled": True}     # .onion toujours désactivés
    assert d["outgoing"] == {"request_timeout": 3.0, "max_request_timeout": 12.0}
    assert "proxies" not in d["outgoing"]                              # aucun mandataire global
    C.valider_settings(C.rendre_yaml(C.generer_settings(cfg, True)), cfg, True)


def test_tor_non_effectif_rien_ne_change(cfg):
    # Tor absent de l'hôte (ou SocksPort non posé) : settings.yml identique à l'avant #4169.
    d = _settings(cfg, False)
    assert d["engines"] == [{"name": "ahmia", "disabled": True}, {"name": "torch", "disabled": True}]
    assert d["outgoing"] == {"request_timeout": 3.0, "max_request_timeout": 6.0}
    assert "socks" not in C.rendre_yaml(C.generer_settings(cfg, False))


def test_tor_desactive_dans_le_toml(tmp_path):
    f = tmp_path / "searxng.toml"
    f.write_text("[sortie]\ntor = false\n")
    c = C.charger(f)
    assert _settings(c, True)["engines"] == [{"name": "ahmia", "disabled": True}, {"name": "torch", "disabled": True}]


def test_liste_et_delais_pilotes_par_le_toml(tmp_path):
    f = tmp_path / "searxng.toml"
    f.write_text('[searxng]\nmoteurs_desactives = ["brave"]\nmax_request_timeout = 20.0\n'
                 '[sortie]\nmoteurs_tor = ["google", "brave"]\nport_socks = 9060\ndelai_moteur = 15.0\n')
    c = C.charger(f)
    d = _settings(c, True)
    moteurs = {m["name"]: m for m in d["engines"]}
    assert moteurs["brave"] == {"name": "brave", "disabled": True, "proxies": {"all://": "socks5h://10.100.0.1:9060"},
                                "timeout": 15.0}
    assert moteurs["google"]["proxies"] == {"all://": "socks5h://10.100.0.1:9060"}
    assert "duckduckgo" not in moteurs and "qwant" not in moteurs
    assert d["outgoing"]["max_request_timeout"] == 20.0               # jamais abaissé


def test_valider_settings_distingue_tor(cfg):
    with pytest.raises(C.ConfigInvalide, match="différente de la configuration"):
        C.valider_settings(C.rendre_yaml(C.generer_settings(cfg, True)), cfg, False)


@pytest.mark.parametrize("toml", [
    "[sortie]\ntor = 1\n",
    '[sortie]\nmoteurs_tor = "google"\n',
    '[sortie]\nmoteurs_tor = ["google\\nSocksPolicy accept *"]\n',
    "[sortie]\nport_socks = 9050\n",
    "[sortie]\nport_socks = 80\n",
    "[sortie]\ndelai_moteur = 120.0\n",
    "[sortie]\nproxy = 'socks5://ailleurs'\n",
])
def test_sortie_refusee(tmp_path, toml):
    f = tmp_path / "searxng.toml"
    f.write_text(toml)
    with pytest.raises(C.ConfigInvalide):
        C.charger(f)


# ── fichiers de l'hôte : torrc et nft ──

def test_torrc_un_seul_socksport_sans_socks_policy(cfg):
    t = C.rendre_torrc(cfg)
    directives = [x for x in t.splitlines() if x and not x.startswith("#")]
    assert directives == ["SocksPort 10.100.0.1:9052 IsolateDestAddr"]
    assert "SocksPolicy" not in t                                      # globale dans Tor : casserait maillage et LAN


def test_nft_seul_searxng_vers_le_port_socks(cfg):
    n = C.rendre_nft(cfg)
    regles = [x.strip() for x in n.splitlines() if "dport" in x]
    assert regles == [
        'iifname "br-lxc" ip saddr 10.100.0.85 ip daddr 10.100.0.1 tcp dport 9052 accept comment "searxng vers Tor (#4169)"',
        'tcp dport 9052 counter drop comment "SocksPort searxng : tout autre client refusé (#4169)"',
    ]
    # Aucune autre ouverture : un seul accept, aucune autre table, aucun flush global, ni iptables.
    assert n.count("accept") == 2                                      # « policy accept » + la règle du conteneur
    assert "flush ruleset" not in n and "iptables" not in n
    assert re.findall(r"^table inet (\S+)", n, re.M) == ["secubox_searxng_tor", "secubox_searxng_tor"]
    assert "delete table inet secubox_searxng_tor" in n                # rechargeable sans empiler
    assert "priority filter - 10" in n


# ── searxngctl : idempotence, rechargement de Tor seulement si le drop-in change ──

class Hote:
    def __init__(self, ctl, tmp_path, monkeypatch, *, present=True, pont=True, verifie=True, nft_ok=True):
        self.appels = []
        self.audit = []
        self.table = False
        self.torrc = tmp_path / "torrc"
        self.torrc.write_text("SocksPort 9050\n")
        self.d = tmp_path / "torrc.d"
        self.nft = tmp_path / "nftables.d" / "zz-secubox-searxng-tor.nft"
        monkeypatch.setattr(ctl, "TORRC", self.torrc)
        monkeypatch.setattr(ctl, "TORRC_D", self.d)
        monkeypatch.setattr(ctl, "NFT_DROPIN", self.nft)
        monkeypatch.setattr(ctl, "tor_present", lambda: present)
        monkeypatch.setattr(ctl, "adresse_pont_presente", lambda cfg: pont)
        monkeypatch.setattr(ctl, "tor_verifie", lambda: self.appels.append("verifie") or verifie)
        monkeypatch.setattr(ctl, "recharger_tor", lambda: self.appels.append("reload-tor") or True)
        monkeypatch.setattr(ctl, "table_nft_chargee", lambda: self.table)

        def charger():
            self.appels.append("nft-f")
            self.table = nft_ok
            return nft_ok

        def retirer():
            self.appels.append("nft-delete")
            self.table = False

        monkeypatch.setattr(ctl, "charger_nft", charger)
        monkeypatch.setattr(ctl, "retirer_table_nft", retirer)
        monkeypatch.setattr(ctl, "audit", lambda ev, d, chemin=None: self.audit.append((ev, d)))

    @property
    def dropin(self):
        return self.d / "70-secubox-searxng-socks.conf"


def test_pose_puis_idempotent(ctl, cfg, tmp_path, monkeypatch):
    h = Hote(ctl, tmp_path, monkeypatch)
    r = ctl.assurer_sortie_tor(cfg)
    assert r["actif"] is True and r["socks"] == SOCKS
    assert h.appels == ["nft-f", "verifie", "reload-tor"]              # nft AVANT le port
    assert h.dropin.read_text() == C.rendre_torrc(cfg)
    assert h.nft.read_text() == C.rendre_nft(cfg)
    assert h.torrc.read_text() == f"SocksPort 9050\n%include {h.d}/*.conf\n"
    assert [e[1]["issue"] for e in h.audit] == ["posee"]
    # Second passage : rien n'est réécrit, ni chargé, ni rechargé, ni audité.
    h.appels.clear()
    r = ctl.assurer_sortie_tor(cfg)
    assert r["actif"] is True and h.appels == [] and len(h.audit) == 1
    assert h.torrc.read_text().count("%include") == 1


def test_table_nft_perdue_rechargee_sans_toucher_tor(ctl, cfg, tmp_path, monkeypatch):
    h = Hote(ctl, tmp_path, monkeypatch)
    ctl.assurer_sortie_tor(cfg)
    h.appels.clear()
    h.table = False                                                    # p. ex. « nft -f /etc/nftables.conf » sans le drop-in
    assert ctl.assurer_sortie_tor(cfg)["actif"] is True
    assert h.appels == ["nft-f"]


def test_changement_de_port_recharge_tor_une_fois(ctl, cfg, tmp_path, monkeypatch):
    h = Hote(ctl, tmp_path, monkeypatch)
    ctl.assurer_sortie_tor(cfg)
    h.appels.clear()
    cfg2 = {**cfg, "sortie": {**cfg["sortie"], "port_socks": 9060}}
    assert ctl.assurer_sortie_tor(cfg2)["actif"] is True
    assert h.appels == ["nft-f", "verifie", "reload-tor"]
    assert "10.100.0.1:9060" in h.dropin.read_text() and "dport 9060" in h.nft.read_text()


def test_tor_refuse_la_configuration_ancien_etat_remis(ctl, cfg, tmp_path, monkeypatch):
    h = Hote(ctl, tmp_path, monkeypatch, verifie=False)
    r = ctl.assurer_sortie_tor(cfg)
    assert r["actif"] is False and "reload-tor" not in h.appels
    assert not h.dropin.exists() and h.torrc.read_text() == "SocksPort 9050\n"
    assert h.audit[-1][1]["issue"] == "refuse"


def test_nft_en_echec_aucun_port_pose(ctl, cfg, tmp_path, monkeypatch):
    h = Hote(ctl, tmp_path, monkeypatch, nft_ok=False)
    r = ctl.assurer_sortie_tor(cfg)
    assert r["actif"] is False and not h.dropin.exists() and "verifie" not in h.appels


@pytest.mark.parametrize("present,pont,toml_tor", [(False, True, True), (True, False, True), (True, True, False)])
def test_retrait_quand_inactif(ctl, cfg, tmp_path, monkeypatch, present, pont, toml_tor):
    h = Hote(ctl, tmp_path, monkeypatch)
    ctl.assurer_sortie_tor(cfg)
    h2 = Hote(ctl, tmp_path, monkeypatch, present=present, pont=pont)
    h2.table = True
    c = {**cfg, "sortie": {**cfg["sortie"], "tor": toml_tor}}
    r = ctl.assurer_sortie_tor(c)
    assert r["actif"] is False
    assert not h.dropin.exists() and not h.nft.exists()
    assert "nft-delete" in h2.appels
    assert ("reload-tor" in h2.appels) == present                      # Tor absent : rien à recharger
    # Puis idempotent : plus rien à faire.
    h2.appels.clear()
    h2.table = False
    assert ctl.assurer_sortie_tor(c)["actif"] is False and h2.appels == []


def test_reload_passe_l_etat_tor_a_settings(ctl, cfg, tmp_path, monkeypatch):
    vus = {}
    monkeypatch.setattr(ctl, "ETAT_ROOT", tmp_path / "etat")
    monkeypatch.setattr(ctl, "assurer_sortie_tor", lambda c, acteur="?": {"actif": True})
    monkeypatch.setattr(ctl, "Conteneur", lambda c: type("Ct", (), {"etat": lambda self: "running"})())
    monkeypatch.setattr(ctl, "appliquer_settings", lambda c, ct, **kw: vus.update(kw) or (0, {"issue": "inchange"}))
    assert ctl.executer_reload(cfg, "sortie-tor", relancer_si_identique=False) == (0, {"issue": "inchange"})
    assert vus["tor"] is True and vus["relancer_si_identique"] is False


def test_paquet_retire_la_sortie_tor():
    prerm = (COMPOSANT / "debian" / "prerm").read_text()
    assert "rm -f /etc/tor/torrc.d/70-secubox-searxng-socks.conf" in prerm
    assert "nft delete table inet secubox_searxng_tor" in prerm
    postinst = (COMPOSANT / "debian" / "postinst").read_text()
    assert "/usr/sbin/searxngctl sortie-tor" in postinst
