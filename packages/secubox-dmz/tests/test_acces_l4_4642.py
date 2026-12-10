# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Accès L4 des redirections dnat (#4642) : compteur nommé des nouvelles connexions et ensemble de sources à
expiration, en OBSERVATION seulement (aucun verdict), relevé en compteurs sans adresse."""
import json
import os
import shutil
import subprocess

import pytest

from test_dmzctl_4484 import _module, _racine

pytestmark = pytest.mark.skipif(os.geteuid() == 0, reason="la racine substituée n'est honorée que hors root")


def test_rendu_compteur_et_sources_sans_verdict(tmp_path):
    m = _module(_racine(tmp_path))
    nft = m.rendu_nft(m.charger_reglage(), au_demarrage=False)
    assert "counter acces_courrier-lgm2 {" in nft
    assert ("set src_courrier-lgm2 { type ipv4_addr; size 65536; flags dynamic,timeout; timeout 24h; }") in nft
    lignes = [x for x in nft.splitlines() if '"dmz:courrier-lgm2:acces"' in x]
    assert len(lignes) == 1
    regle = lignes[0]
    assert 'ct state new counter name "acces_courrier-lgm2" update @src_courrier-lgm2 { ip saddr }' in regle
    # Observation seulement : jamais de verdict sur la règle d'accès.
    for verdict in ("drop", "accept", "reject", "dnat", "return", "jump", "goto"):
        assert f" {verdict} " not in f" {regle} ".replace("comment", ""), verdict
    # Placée AVANT la règle dnat (même chaîne) : sinon le verdict dnat l'empêcherait d'être vue.
    i_acces = nft.index('"dmz:courrier-lgm2:acces"')
    i_dnat = nft.index('dnat ip to 10.6.2.41 comment "dmz:courrier-lgm2"')
    assert i_acces < i_dnat


def test_rendu_sans_dnat_actif_aucun_objet(tmp_path):
    m = _module(_racine(tmp_path))
    r = m.charger_reglage()
    for x in r["redirections"]:
        if x["type"] == "dnat":
            x["actif"] = False
    nft = m.rendu_nft(r, au_demarrage=False)
    assert "acces_" not in nft and "src_" not in nft


@pytest.mark.skipif(not shutil.which("nft") or not shutil.which("unshare"), reason="nft ou unshare absent")
def test_rendu_accepte_par_nft(tmp_path):
    """Syntaxe vérifiée par nft lui-même, dans un espace de noms réseau jetable (aucune règle réelle)."""
    m = _module(_racine(tmp_path))
    nft = m.rendu_nft(m.charger_reglage(), au_demarrage=False)
    # La chaîne de saut vit dans inet filter : on la crée d'abord dans l'espace jetable.
    texte = "table inet filter { chain input { type filter hook input priority 0; }; }\n" + nft
    f = tmp_path / "essai.nft"
    f.write_text(texte)
    r = subprocess.run(["unshare", "-rn", "nft", "-c", "-f", str(f)], capture_output=True, text=True)
    if r.returncode != 0 and "Operation not permitted" in r.stderr + r.stdout:
        pytest.skip("espaces de noms non permis ici")
    assert r.returncode == 0, r.stderr


def _table_json():
    return json.dumps({"nftables": [
        {"metainfo": {"version": "1.1.3"}},
        {"counter": {"family": "inet", "name": "acces_courrier-lgm2", "table": "secubox_dmz",
                     "packets": 7, "bytes": 420}},
        {"set": {"family": "inet", "name": "src_courrier-lgm2", "table": "secubox_dmz", "type": "ipv4_addr",
                 "elem": [{"elem": {"val": "203.0.113.9", "timeout": 86400, "expires": 80000}},
                          {"elem": {"val": "192.168.1.254", "timeout": 86400, "expires": 80000}},
                          {"elem": {"val": "198.51.100.7", "timeout": 86400, "expires": 80000}}]}},
        {"rule": {"family": "inet", "table": "secubox_dmz", "chain": "prerouting", "comment": "dmz:courrier-lgm2:acces",
                  "expr": [{"counter": "acces_courrier-lgm2"}]}},
        {"rule": {"family": "inet", "table": "secubox_dmz", "chain": "prerouting", "comment": "dmz:courrier-lgm2",
                  "expr": [{"counter": {"packets": 9, "bytes": 540}}]}},
    ]})


def test_acces_l4_compteurs_sans_adresse(tmp_path, monkeypatch):
    m = _module(_racine(tmp_path))
    monkeypatch.setenv("SBX_DMZ_SORTIE_NFT", _table_json())
    acces = m.acces_l4(m.charger_reglage())
    assert acces["present"] is True
    r = acces["redirections"]["courrier-lgm2"]
    assert r == {"connexions": 7, "sources": 3, "sources_locales": 1, "ports": [25, 465, 993, 995, 4190],
                 "description": r["description"], "fenetre_sources_h": 24}
    texte = json.dumps(acces)
    for ip in ("203.0.113.9", "192.168.1.254", "198.51.100.7", "10.6.2.41"):
        assert ip not in texte


def test_compteur_nomme_ne_casse_pas_les_releves(tmp_path, monkeypatch):
    """Une règle portant un compteur NOMMÉ (« counter »: "acces_x") n'est pas un dict : les relevés l'ignorent."""
    m = _module(_racine(tmp_path))
    monkeypatch.setenv("SBX_DMZ_SORTIE_NFT", _table_json())
    assert m.compteurs_nft()["dmz:courrier-lgm2"]["paquets"] == 9
    assert m.nft_detail()["regles"]["prerouting|dmz:courrier-lgm2"]["paquets"] == 9


def test_ecrire_acces_l4_double_tampon(tmp_path, monkeypatch):
    m = _module(_racine(tmp_path))
    monkeypatch.setenv("SBX_DMZ_SORTIE_NFT", _table_json())
    assert m.ecrire_acces_l4() is True
    f = m.ACCES_L4
    d = json.loads(f.read_text())
    assert d["redirections"]["courrier-lgm2"]["connexions"] == 7 and d["ts"]
    assert oct(f.stat().st_mode & 0o777) == "0o644"
    # Passe dégradée (table illisible) : le relevé complet précédent n'est JAMAIS écrasé.
    monkeypatch.setenv("SBX_DMZ_SORTIE_NFT", "")
    assert m.ecrire_acces_l4() is False
    assert json.loads(f.read_text())["redirections"]["courrier-lgm2"]["connexions"] == 7
