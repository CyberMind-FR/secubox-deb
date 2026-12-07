# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4562 — endpoint du maître chez un pair (incident gk1 du 07/12) et garde du mode actif.

Topologie réelle : maître gk2 (10.10.0.1, LAN 192.168.1.200, WAN 82.67.100.75, port wg-mesh 51822) ; gk1 sur un autre
site (LAN 192.168.0.0/24 de sa box, WAN 82.65.224.119). L'enrôlement avait écrit 192.168.1.200:51822 chez gk1."""
import ast
import json
import re
import time
from pathlib import Path

import pytest

from api import endpoint_maitre as em
from api import mesh, wg_appliquer
from tests.test_maillage_pairs_3133 import K_A, K_B, K_MAITRE, K_MOI, _charger, _direct, _evenements, env  # noqa: F401

LAN_GK2 = "192.168.1.200:51822"
PUBLIC_GK2 = "82.67.100.75:51822"
RESEAUX_GK1 = [em.ipaddress.ip_network("192.168.0.0/24"), em.ipaddress.ip_network("10.10.0.0/24")]
RESEAUX_LAN_GK2 = [em.ipaddress.ip_network("192.168.1.0/24"), em.ipaddress.ip_network("10.10.0.0/24")]
OFFRE = {"master_public_key": K_MAITRE, "master_port": 51822, "master_mesh_ip": "10.10.0.1",
         "address": "10.10.0.8/24", "network": "10.10.0.0/24", "master_endpoint_public": "gk2.secubox.in:51822"}


def _routes(*reseaux_hex):
    tete = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"
    return tete + "".join("eth0\t%s\t00000000\t0001\t0\t0\t0\t%s\t0\t0\t0\n" % r for r in reseaux_hex)


# --- réseaux locaux -------------------------------------------------------------------------------------------------

def test_reseaux_locaux_lit_les_routes_sans_passerelle(tmp_path):
    f = tmp_path / "route"
    f.write_text(_routes(("0000A8C0", "00FFFFFF"), ("00000000", "00000000"))
                 + "eth0\t00000000\t0100A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0\n")
    assert [str(r) for r in em.reseaux_locaux(str(f))] == ["192.168.0.0/24"]
    assert em.reseaux_locaux(str(tmp_path / "absent")) == []


# --- jonction -------------------------------------------------------------------------------------------------------

def test_jonction_autre_site_recoit_l_endpoint_public():
    # gk1 sur son site : 192.168.1.200 est privée mais PAS sur ses réseaux reliés -> annonce publique, jamais le LAN
    assert em.endpoint_pour_jonction(dict(OFFRE, master_endpoint=PUBLIC_GK2), "192.168.1.200", RESEAUX_GK1) == PUBLIC_GK2
    assert em.endpoint_pour_jonction(OFFRE, "192.168.1.200", RESEAUX_GK1) == "gk2.secubox.in:51822"
    etat = mesh.appliquer_offre({"private_key": "x"}, OFFRE, "192.168.1.200", RESEAUX_GK1)
    assert mesh.pair_maitre(etat)["endpoint"] == "gk2.secubox.in:51822"
    assert mesh.pair_maitre(etat)["endpoint_public"] == "gk2.secubox.in:51822"


def test_jonction_meme_site_garde_le_lan():
    assert em.endpoint_pour_jonction(OFFRE, "192.168.1.200", RESEAUX_LAN_GK2) == LAN_GK2
    etat = mesh.appliquer_offre({}, OFFRE, "192.168.1.200", RESEAUX_LAN_GK2)
    assert mesh.pair_maitre(etat)["endpoint"] == LAN_GK2


def test_jonction_autre_site_sans_annonce_refusee_jamais_le_lan():
    offre = {k: v for k, v in OFFRE.items() if k != "master_endpoint_public"}
    with pytest.raises(ValueError):
        em.endpoint_pour_jonction(offre, "192.168.1.200", RESEAUX_GK1)
    assert em.endpoint_pour_jonction(offre, "82.67.100.75", RESEAUX_GK1) == PUBLIC_GK2       # adresse jointe publique
    assert em.endpoint_pour_jonction(offre, "gk2.secubox.in", []) == "gk2.secubox.in:51822"  # nom joint


def test_appliquer_offre_sans_reseaux_inchange():
    assert mesh.pair_maitre(mesh.appliquer_offre({}, OFFRE, "192.168.1.200"))["endpoint"] == LAN_GK2


# --- réparation (fonction pure) ---------------------------------------------------------------------------------------

def _etat_gk1(endpoint=LAN_GK2):
    return {"role": "peer", "private_key": "secret", "public_key": K_MOI, "address": "10.10.0.8/24",
            "listen_port": 51822,
            "peers": [{"public_key": K_MAITRE, "allowed_ips": "10.10.0.0/24", "mesh_ip": "10.10.0.1",
                       "endpoint": endpoint, "name": "master"}]}


def test_reparation_lan_d_un_autre_site_vers_endpoint_vu():
    t = 1_000_000
    r = em.reparation(_etat_gk1(), {K_MAITRE: PUBLIC_GK2}, {K_MAITRE: t - 30}, RESEAUX_GK1, t, K_MAITRE)
    assert r == (K_MAITRE, LAN_GK2, PUBLIC_GK2)
    nouvel = em.avec_endpoint_maitre(_etat_gk1(), K_MAITRE, PUBLIC_GK2)
    assert nouvel["private_key"] == "secret" and nouvel["public_key"] == K_MOI          # clés intactes
    assert mesh.pair_maitre(nouvel)["public_key"] == K_MAITRE


@pytest.mark.parametrize("etat,vus,age,reseaux,ancre", [
    (_etat_gk1(PUBLIC_GK2), {K_MAITRE: PUBLIC_GK2}, 30, RESEAUX_GK1, K_MAITRE),     # déjà bon : idempotent
    (_etat_gk1(), {K_MAITRE: PUBLIC_GK2}, 30, RESEAUX_LAN_GK2, K_MAITRE),           # même site : LAN légitime
    (_etat_gk1(), {K_MAITRE: PUBLIC_GK2}, 200, RESEAUX_GK1, K_MAITRE),              # poignée trop vieille
    (_etat_gk1(), {K_MAITRE: "192.168.1.200:51822"}, 30, RESEAUX_GK1, K_MAITRE),    # vu privé
    (_etat_gk1(), {}, 30, RESEAUX_GK1, K_MAITRE),                                   # rien de vu
    (_etat_gk1(), {K_MAITRE: PUBLIC_GK2}, 30, RESEAUX_GK1, K_A),                    # pas le maître de l'ancre
    (_etat_gk1("gk2.secubox.in:51822"), {K_MAITRE: PUBLIC_GK2}, 30, RESEAUX_GK1, K_MAITRE),   # nom : intact
])
def test_reparation_rien_a_faire(etat, vus, age, reseaux, ancre):
    t = 1_000_000
    assert em.reparation(etat, vus, {K_MAITRE: t - age}, reseaux, t, ancre) is None


# --- réparation dans secubox-maillage-pairs ---------------------------------------------------------------------------

@pytest.fixture
def gk1(env, tmp_path, monkeypatch):  # noqa: F811
    env.etat.write_text(json.dumps(_etat_gk1()))
    env.endpoints = tmp_path / "endpoints.json"
    env.endpoints.write_text(json.dumps({"written_at": int(time.time()), "endpoints": {K_MAITRE: PUBLIC_GK2}}))
    routes = tmp_path / "routes"
    routes.write_text(_routes(("0000A8C0", "00FFFFFF")))          # 192.168.0.0/24 : LAN du site de gk1
    monkeypatch.setenv("SBX_PAIRS_ENDPOINTS", str(env.endpoints))
    monkeypatch.setenv("SBX_PAIRS_ROUTES", str(routes))
    env.poignees_ecrire(**{K_MAITRE: int(time.time()) - 20})
    return env


def test_cycle_repare_puis_ne_reecrit_plus(gk1):
    m = _charger()
    assert m.synchroniser() == 0
    doc = json.loads(gk1.etat.read_text())
    assert mesh.pair_maitre(doc)["endpoint"] == PUBLIC_GK2 and doc["private_key"] == "secret"
    ev = [e for e in _evenements(gk1) if e["evenement"] == "automesh_endpoint_maitre_corrige"]
    assert len(ev) == 1 and ev[0]["ancien"] == LAN_GK2 and ev[0]["nouveau"] == PUBLIC_GK2
    ino = gk1.etat.stat().st_mtime_ns
    assert _charger().synchroniser() == 0                     # second cycle : rien à réécrire
    assert gk1.etat.stat().st_mtime_ns == ino
    assert len([e for e in _evenements(gk1) if e["evenement"] == "automesh_endpoint_maitre_corrige"]) == 1


def test_cycle_ne_repare_pas_sans_poignee_recente(gk1):
    gk1.poignees_ecrire(**{K_MAITRE: int(time.time()) - 600})
    assert _charger().synchroniser() == 0
    assert mesh.pair_maitre(json.loads(gk1.etat.read_text()))["endpoint"] == LAN_GK2


# --- garde du mode actif ----------------------------------------------------------------------------------------------

LISTE_ACTIF = {"version": 1, "pairs": [
    {"nom": "gk3", "cle_publique": K_A, "mesh_ip": "10.10.0.5", "endpoint": "192.168.1.5:51822", "site": "maitre",
     "endpoint_lan": "192.168.1.5:51822"},
    {"nom": "moi", "cle_publique": K_MOI, "mesh_ip": "10.10.0.8", "endpoint": "x", "site": "82.65.224.119"}]}


@pytest.fixture
def actif(gk1, monkeypatch):
    """gk1 en automesh actif, endpoint maître déjà public ; un lien direct obsolète (gk6) à retirer."""
    etat = _etat_gk1(PUBLIC_GK2)
    etat["peers"].append(_direct("gk6", K_B, "10.10.0.6", "192.168.1.6:51822"))
    gk1.etat.write_text(json.dumps(etat))
    gk1.conf.write_text('[automesh]\nmode = "actif"\n')
    monkeypatch.delenv("SBX_PAIRS_GARDE")
    gk1.maitre(corps=LISTE_ACTIF)
    return gk1


def _module_garde(maitre_repond, horloge_depart=None):
    m = _charger()
    t = [horloge_depart or time.time()]
    attentes = []

    def attendre(s):
        attentes.append(s)
        t[0] += s
    m._attendre, m._horloge = attendre, lambda: t[0]
    m._sonder = lambda ip: maitre_repond
    return m, attentes


def test_garde_maitre_revenu_garde_l_application(actif):
    m, attentes = _module_garde(True)
    assert m.synchroniser() == 0
    doc = json.loads(actif.etat.read_text())
    assert mesh.pair_maitre(doc) is not None                                   # maître jamais retiré
    assert K_B not in {p["public_key"] for p in doc["peers"]}                  # gk6 retiré (appliqué)
    assert attentes == [10]
    assert not [e for e in _evenements(actif) if e["evenement"] == "automesh_retour_arriere"]


def test_garde_retour_arriere_si_le_maitre_ne_revient_pas(actif):
    m, attentes = _module_garde(False)
    assert m.synchroniser() == 1
    assert sum(attentes) >= 90 and sum(attentes) <= 100                      # au plus ~90 s, sans attente réelle
    doc = json.loads(actif.etat.read_text())
    assert mesh.pair_maitre(doc)["endpoint"] == PUBLIC_GK2                    # endpoint vu avant
    assert K_B in {p["public_key"] for p in doc["peers"] if p.get("direct")}   # gk6 rétabli
    assert K_A not in {p["public_key"] for p in doc["peers"]}                  # l'ajout est défait
    assert doc["private_key"] == "secret"
    ev = [e for e in _evenements(actif) if e["evenement"] == "automesh_retour_arriere"]
    assert len(ev) == 1 and ev[0]["retablis"] == "gk6"
    # cycle suivant : observation (comportement #3133, pas le choix actif), donc ni garde ni nouveau retour arrière
    m2, attentes2 = _module_garde(False)
    assert m2._mode_effectif(time.time()) == "observation"
    assert m2.synchroniser() == 0
    assert attentes2 == [] and len([e for e in _evenements(actif) if e["evenement"] == "automesh_retour_arriere"]) == 1


def test_garde_poignee_vieille_meme_si_le_maitre_repond(actif):
    actif.poignees_ecrire(**{K_MAITRE: int(time.time()) - 400})
    m, _ = _module_garde(True)
    assert m.synchroniser() == 1
    assert [e for e in _evenements(actif) if e["evenement"] == "automesh_retour_arriere"]


def test_etat_retour_arriere_ne_retire_jamais_le_maitre():
    avant = _etat_gk1(PUBLIC_GK2)
    courant = {**avant, "peers": []}                                          # même un état courant sans maître…
    m = _charger()
    r = m.etat_retour_arriere(avant, {"etat_avant": avant, "cle": K_MAITRE, "ep_avant": PUBLIC_GK2})
    assert mesh.pair_maitre(r)["endpoint"] == PUBLIC_GK2
    r2 = m.etat_retour_arriere(courant, {"etat_avant": avant, "cle": K_MAITRE, "ep_avant": None})
    assert r2["peers"] == []                                                  # …n'est jamais « complété » à tort


# --- application à chaud : wg set ciblés, jamais setconf/syncconf -----------------------------------------------------

CONF = f"""[Interface]
PrivateKey = secret
Address = 10.10.0.8/24
ListenPort = 51822

[Peer]
PublicKey = {K_MAITRE}
Endpoint = {LAN_GK2}
AllowedIPs = 10.10.0.0/24
PersistentKeepalive = 25

[Peer]
PublicKey = {K_A}
Endpoint = 192.168.1.5:51822
PersistentKeepalive = 25
"""


def _dump(t, hs_maitre, ep_maitre=PUBLIC_GK2, extra=""):
    return (f"privee\tpublique\t51822\toff\n"
            f"{K_MAITRE}\t(none)\t{ep_maitre}\t10.10.0.0/24\t{hs_maitre}\t1\t1\t25\n" + extra)


def test_wg_set_garde_l_endpoint_appris_du_maitre_vivant():
    t = 1_000_000
    cmds = wg_appliquer.commandes(CONF, _dump(t, t - 30), t)
    assert ["wg", "set", "wg-mesh", "peer", K_A, "endpoint", "192.168.1.5:51822", "allowed-ips", "",
            "persistent-keepalive", "25"] in cmds
    assert not any(K_MAITRE in c for c in cmds)                               # endpoint public appris gardé


def test_wg_set_maitre_muet_recoit_l_endpoint_ecrit():
    t = 1_000_000
    cmds = wg_appliquer.commandes(CONF, _dump(t, t - 400), t)
    assert ["wg", "set", "wg-mesh", "peer", K_MAITRE, "endpoint", LAN_GK2] in cmds


def test_wg_set_retire_un_direct_jamais_le_maitre():
    t = 1_000_000
    conf_sans_maitre = CONF.split("[Peer]")[0]
    extra = f"{K_B}\t(none)\t192.168.1.6:51822\t10.10.0.6/32\t{t - 10}\t1\t1\t25\n"
    cmds = wg_appliquer.commandes(conf_sans_maitre, _dump(t, t - 30, extra=extra), t)
    assert ["wg", "set", "wg-mesh", "peer", K_B, "remove"] in cmds
    assert not any(K_MAITRE in c for c in cmds)


def test_wg_set_rien_si_identique():
    t = 1_000_000
    extra = f"{K_A}\t(none)\t192.168.1.5:51822\t(none)\t{t - 10}\t1\t1\t25\n"
    assert wg_appliquer.commandes(CONF, _dump(t, t - 30, extra=extra), t) == []


def test_main_n_execute_que_des_wg_set(tmp_path):
    conf = tmp_path / "wg-mesh.conf"
    conf.write_text(CONF)
    appels = []

    class R:
        stdout = _dump(time.time(), 0)

    def executer(cmd, **k):
        appels.append(cmd)
        assert k.get("check") is True and k.get("timeout")
        return R()
    assert wg_appliquer.main(str(conf), executer) == 0
    assert appels[0] == ["wg", "show", "wg-mesh", "dump"]
    assert all(c[:3] == ["wg", "set", "wg-mesh"] for c in appels[1:])


def _chaines_executables(source):
    """Chaînes d'un source Python hors docstrings."""
    arbre = ast.parse(source)
    docs = set()
    for n in ast.walk(arbre):
        if isinstance(n, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and n.body \
                and isinstance(n.body[0], ast.Expr) and isinstance(n.body[0].value, ast.Constant):
            docs.add(id(n.body[0].value))
    return [n.value for n in ast.walk(arbre) if isinstance(n, ast.Constant) and isinstance(n.value, str)
            and id(n) not in docs]


def test_aucune_commande_setconf_ni_syncconf_dans_le_paquet():
    racine = Path(__file__).resolve().parents[1]
    for dossier in ("api", "sbin", "scripts"):
        for f in sorted((racine / dossier).iterdir()):
            if not f.is_file():
                continue
            texte = f.read_text(errors="replace")
            if f.suffix == ".py" or texte.startswith("#!/usr/bin/env python3") or texte.startswith("#!/usr/bin/python3"):
                assert not [c for c in _chaines_executables(texte) if re.search(r"\b(sync|set)conf\b", c)], f
            else:
                for ligne in texte.splitlines():
                    if not ligne.lstrip().startswith("#"):
                        assert not re.search(r"\bwg\s+(sync|set)conf\b", ligne.split(" #")[0]), (f, ligne)
