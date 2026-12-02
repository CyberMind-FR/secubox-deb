# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Garde-fous des bans fédérés (#4093 ; audit #4091, constats F2, F3, F4, F5, F8)."""
import hashlib
import ipaddress
import shutil
import subprocess
from datetime import datetime, timedelta, timezone

import pytest

from annuaire import garde_bans as G
from annuaire.crypto import canonical_bytes, did_from_pubkey, generate_keypair, sign
from annuaire.log import Journal
from annuaire.model import BanRecord, Identity, MemberState, Op
from annuaire.threatmesh import meshban_ruleset
from annuaire.verbs import _get_member_dids, export_entries, import_entries, publish_ban, revoke_ban


@pytest.fixture
def journal(tmp_path):
    return Journal(str(tmp_path / "j.db"))


def _membre(journal):
    priv, pub = generate_keypair()
    did = did_from_pubkey(pub)
    ident = Identity(did=did, pubkey=pub.hex(), self_cert_digest=hashlib.sha256(pub).hexdigest()[:32],
                     state=MemberState.MEMBER)
    payload = {k: v for k, v in ident.model_dump().items() if k not in ("sig", "signer_did")}
    journal.append(op=Op.INVITE_ACCEPT, payload_type="Identity", payload=payload, author=did,
                   sig=sign(priv, canonical_bytes(payload)), author_pubkey_hex=pub.hex())
    return priv, did


def _ban_forge(ip, expires_at=None):
    """Ce qu'un pair malveillant relaie : un ban signé par une clé créée à la volée, jamais admise."""
    priv, pub = generate_keypair()
    did = did_from_pubkey(pub)
    rec = BanRecord(ban_id=f"ban-{ip}", publisher=did, ip=ip, expires_at=expires_at)
    p = {k: v for k, v in rec.model_dump().items() if k not in ("sig", "signer_did")}
    return {"op": Op.BAN_PUBLISH.value, "payload_type": "BanRecord", "payload": p, "author": did,
            "sig": sign(priv, canonical_bytes(p)), "author_pubkey": pub.hex()}


def _gardes(journal, moi, **kw):
    return G.bans_gardes(journal, moi, _get_member_dids(journal), **kw)


def test_ban_d_une_cle_inconnue_ingere_mais_jamais_applique(journal):
    _, moi = _membre(journal)
    r = import_entries(journal, [_ban_forge("203.0.113.9"), _ban_forge("8.8.8.8")])
    assert r["ingested"] == 2                      # le journal accepte une entrée bien signée : c'est son rôle
    gardes, ecartes = _gardes(journal, moi)
    assert gardes == [] and ecartes == {"auteur_non_membre": 2}


def test_membre_revoque_ses_bans_ne_s_appliquent_plus(journal):
    _, moi = _membre(journal)
    priv_b, b = _membre(journal)
    publish_ban(journal, priv_b, b, ip="8.8.4.4", ttl_s=3600)
    assert [x["ip"] for x in _gardes(journal, moi)[0]] == ["8.8.4.4"]
    gardes, ecartes = G.bans_gardes(journal, moi, _get_member_dids(journal) - {b})   # b n'est plus membre
    assert gardes == [] and ecartes == {"auteur_non_membre": 1}


@pytest.mark.parametrize("ip", ["192.168.1.1", "10.10.0.2", "127.0.0.1", "169.254.1.1", "100.64.0.5", "224.0.0.1",
                                "0.0.0.0", "fe80::1", "fc00::1", "::1", "pas-une-adresse", "198.51.100.7"])
def test_adresse_jamais_bannie_meme_par_un_membre(journal, ip):
    _, moi = _membre(journal)
    priv_b, b = _membre(journal)
    publish_ban(journal, priv_b, b, ip=ip, ttl_s=3600)
    publish_ban(journal, priv_b, b, ip="8.8.8.8", ttl_s=3600)
    gardes, ecartes = _gardes(journal, moi)
    assert [x["ip"] for x in gardes] == ["8.8.8.8"]
    assert sum(v for k, v in ecartes.items() if k.startswith("adresse_")) == 1


def test_plages_protegees_et_adresses_de_la_box(journal, tmp_path):
    env = tmp_path / "protegees.env"
    env.write_text('# commentaire\nSECUBOX_WAF_PROTEGEES="9.9.9.0/24, 2606:4700::/32,nimporte"\n')
    interdites = G.lire_protegees(env) + [ipaddress.ip_network("1.0.0.1")]            # 1.0.0.1 : adresse de la box
    priv, moi = _membre(journal)
    for ip in ("9.9.9.9", "2606:4700::1111", "1.0.0.1", "8.8.8.8"):
        publish_ban(journal, priv, moi, ip=ip)                                         # même les bans de la box
    gardes, ecartes = _gardes(journal, moi, interdites=interdites)
    assert [x["ip"] for x in gardes] == ["8.8.8.8"] and ecartes == {"adresse_protegee": 3}
    assert G.lire_protegees(tmp_path / "absent.env") == []


def test_duree_plafonnee_a_la_reception(journal):
    _, moi = _membre(journal)
    priv_b, b = _membre(journal)
    publish_ban(journal, priv_b, b, ip="8.8.8.8")                                      # sans durée
    publish_ban(journal, priv_b, b, ip="8.8.4.4", ttl_s=30 * 86400)                    # un mois demandé
    publish_ban(journal, priv_b, b, ip="1.1.1.1", ttl_s=3600)                          # une heure
    now = datetime.now(timezone.utc)
    gardes, ecartes = _gardes(journal, moi, maintenant=now)
    assert {x["ip"] for x in gardes} == {"8.8.8.8", "8.8.4.4", "1.1.1.1"} and ecartes == {"duree_plafonnee": 2}
    for x in gardes:
        assert datetime.fromisoformat(x["expire"]) <= now + timedelta(days=7, seconds=5)
    assert {x["ip"] for x in _gardes(journal, moi, maintenant=now + timedelta(hours=2))[0]} == {"8.8.8.8", "8.8.4.4"}
    assert _gardes(journal, moi, maintenant=now + timedelta(days=8))[0] == []         # éteints sans rien faire


def test_ban_de_la_box_garde_sa_duree_et_se_revoque(journal):
    priv, moi = _membre(journal)
    publish_ban(journal, priv, moi, ip="8.8.8.8")                                      # décision locale, sans durée
    loin = datetime.now(timezone.utc) + timedelta(days=60)
    assert [x["ip"] for x in _gardes(journal, moi, maintenant=loin)[0]] == ["8.8.8.8"]
    revoke_ban(journal, priv, moi, "8.8.8.8")
    assert _gardes(journal, moi, maintenant=loin)[0] == []


def test_echeance_illisible_d_un_autre_noeud_ecartee(journal):
    _, moi = _membre(journal)
    priv_b, b = _membre(journal)
    rec = BanRecord(ban_id="ban-x", publisher=b, ip="8.8.8.8", expires_at="jamais")
    p = {k: v for k, v in rec.model_dump().items() if k not in ("sig", "signer_did")}
    journal.append(op=Op.BAN_PUBLISH, payload_type="BanRecord", payload=p, author=b, sig=sign(priv_b, canonical_bytes(p)))
    assert _gardes(journal, moi) == ([], {"duree_illisible": 1})


def test_ipv6_applique_et_table_valide():
    regles = meshban_ruleset(["8.8.8.8", "2001:4860:4860::8888", "2001:4860:4860:0::8888", "pas-une-adresse"])
    assert "type ipv6_addr" in regles and "0x00100000 == 0 ip6 saddr @banned6 drop" in regles
    assert regles.count("2001:4860:4860::8888") == 1 and "8.8.8.8" in regles
    assert "type ipv4_addr\n    }" in meshban_ruleset(["2001:4860:4860::8888"])        # set vide : pas d'« elements = { } »
    if shutil.which("unshare") and shutil.which("nft") \
            and subprocess.run(["unshare", "-rn", "nft", "list", "ruleset"], capture_output=True).returncode == 0:
        for texte in (regles, meshban_ruleset([])):
            r = subprocess.run(["unshare", "-rn", "nft", "-c", "-f", "-"], input=texte, capture_output=True, text=True)
            assert r.returncode == 0, r.stderr


def test_audit_seulement_quand_le_compte_change(tmp_path):
    etat, audit = tmp_path / "e.json", tmp_path / "audit.log"
    assert G.auditer_si_change({}, etat, audit) is False and not audit.exists()       # rien d'écarté : rien d'écrit
    assert G.auditer_si_change({"auteur_non_membre": 2}, etat, audit) is True
    assert G.auditer_si_change({"auteur_non_membre": 2}, etat, audit) is False        # 60 s plus tard : même compte
    assert G.auditer_si_change({}, etat, audit) is True                                # retour à la normale : dit aussi
    lignes = audit.read_text().splitlines()
    assert len(lignes) == 2 and "bans_federes_ecartes auteur_non_membre=2" in lignes[0] and lignes[1].endswith("aucun")


def test_export_import_d_un_membre_reste_applique(journal, tmp_path):
    """Non-régression : la fédération ordinaire entre deux nœuds admis fonctionne toujours."""
    priv_a, a = _membre(journal)
    publish_ban(journal, priv_a, a, ip="8.8.8.8", ttl_s=3600)
    autre = Journal(str(tmp_path / "autre.db"))
    _, moi = _membre(autre)
    import_entries(autre, export_entries(journal))
    assert [x["ip"] for x in _gardes(autre, moi)[0]] == ["8.8.8.8"]
