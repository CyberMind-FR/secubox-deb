# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4562 — preuve ACTIVE d'endpoint public par sonde UDP marquée.

Cas réel : gk1 (10.10.0.8, WAN 82.65.224.119, wg-mesh :51822) est vu par gk2 depuis le port source traduit 59631 ;
l'entrée 82.65.224.119:51822 marche. La sonde doit le prouver ; la preuve « port » ne le pouvait pas."""
import base64
import importlib.machinery
import importlib.util
import json
import re
import shutil
import subprocess
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from api import main, sonde
from api import pairs_directs as pd

RACINE = Path(__file__).resolve().parents[1]
WAN_GK1, WAN_GK2 = "82.65.224.119", "82.67.100.75"
CAND_GK1 = WAN_GK1 + ":51822"
T0 = 1_000_000.0
JETON_A, JETON_B = "0123456789abcdef", "fedcba9876543210"


def cle(n):
    return base64.b64encode(bytes([n]) * 32).decode()


K_GK1, K_GK3 = cle(8), cle(5)


def _charger(nom):
    ld = importlib.machinery.SourceFileLoader(nom.replace("-", "_"), str(RACINE / "scripts" / nom))
    spec = importlib.util.spec_from_loader(ld.name, ld)
    m = importlib.util.module_from_spec(spec)
    ld.exec_module(m)
    return m


def _jetons(*valeurs):
    it = iter(valeurs)
    return lambda: next(it)


# --- charge et marqueur ------------------------------------------------------------------------------------------------

def test_charge_courte_fixe_et_jamais_un_message_wireguard():
    c = sonde.charge(JETON_A)
    assert c == b"SBXSONDE" + bytes.fromhex(JETON_A) and len(c) == 16
    assert c[0] not in (1, 2, 3, 4)            # type de message WireGuard : 1..4 puis trois zéros
    with pytest.raises(ValueError):
        sonde.charge("pas-un-jeton")
    assert sonde.jeton_valide(sonde.nouveau_jeton())


def test_candidat_ip_wan_plus_port_d_ecoute():
    assert sonde.candidat(WAN_GK1, 51822) == CAND_GK1
    for ip, port in (("192.168.1.94", 51822), ("100.64.0.1", 51822), (WAN_GK1, 0), (WAN_GK1, True), (None, 51822)):
        assert sonde.candidat(ip, port) is None


# --- maître : sonde reçue -> prouvé ; jeton faux ou périmé -> non -----------------------------------------------------

def _declaree(etat=None, recus=(), maintenant=T0, site=WAN_GK1, jeton=JETON_A, cand=CAND_GK1, ip_locale=WAN_GK2):
    return sonde.declarer(etat, K_GK1, "gk1", cand, list(recus), site, ip_locale, maintenant, generer=lambda: jeton)


def test_sonde_recue_prouve_l_endpoint_public():
    etat, rep, ev = _declaree()
    assert rep == {"jeton": JETON_A, "motif": None} and ev == []
    assert sonde.preuve_publiable(etat, K_GK1, T0) == {}
    etat, rep, ev = _declaree(etat, recus=[JETON_A], maintenant=T0 + 400)
    assert sonde.preuve_publiable(etat, K_GK1, T0 + 400) == {"endpoint_public": CAND_GK1, "preuve": "sonde",
                                                             "prouve_a": int(T0 + 400)}
    assert ev == [{"pair": "gk1", "resultat": "prouve", "endpoint": CAND_GK1}]
    # même jeton renvoyé au cycle suivant : preuve renouvelée, pas de second audit
    etat, _, ev = _declaree(etat, recus=[JETON_A], maintenant=T0 + 460)
    assert ev == []
    # la preuve vit 30 min sans renouvellement
    assert sonde.preuve_publiable(etat, K_GK1, T0 + 460 + sonde.PREUVE_VALIDITE_S + 1) == {}


def test_jeton_faux_ne_prouve_rien():
    etat, _, _ = _declaree()
    etat, _, ev = _declaree(etat, recus=[JETON_B], maintenant=T0 + 120)
    assert sonde.preuve_publiable(etat, K_GK1, T0 + 120) == {}
    assert ev == [{"pair": "gk1", "resultat": "jeton_refuse"}]
    # valeur mal formée : ignorée
    etat, _, ev = _declaree(etat, recus=["SBXSONDE", 5], maintenant=T0 + 130)
    assert sonde.preuve_publiable(etat, K_GK1, T0 + 130) == {} and ev == []


def test_jeton_perime_ne_prouve_rien_et_tourne():
    etat, _, _ = _declaree()
    tard = T0 + sonde.VALIDITE_JETON_S + 1
    etat, rep, ev = _declaree(etat, recus=[JETON_A], maintenant=tard, jeton=JETON_B)
    assert sonde.preuve_publiable(etat, K_GK1, tard) == {}
    assert ev == [{"pair": "gk1", "resultat": "jeton_refuse"}]
    assert rep["jeton"] == JETON_B                    # nouveau jeton pour le nouveau cycle


def test_jeton_d_une_autre_cible_ne_prouve_rien():
    etat, _, _ = sonde.declarer(None, K_GK3, "gk3b", CAND_GK1, [], WAN_GK1, WAN_GK2, T0, generer=lambda: JETON_B)
    etat, _, _ = _declaree(etat)
    etat, _, _ = _declaree(etat, recus=[JETON_B], maintenant=T0 + 100)
    assert sonde.preuve_publiable(etat, K_GK1, T0 + 100) == {}


@pytest.mark.parametrize("site, ip_locale, cand, motif", [
    ("maitre", WAN_GK2, CAND_GK1, "même site"),                 # vu en adresse privée : sur le LAN du maître
    (None, WAN_GK2, CAND_GK1, "même site"),                     # site inconnu : pas de sonde à l'aveugle
    (WAN_GK2, WAN_GK2, WAN_GK2 + ":51822", "même site"),        # même IP WAN que le maître
    (WAN_GK1, WAN_GK2, "82.64.10.20:51822", "différent"),       # adresse tierce déclarée : jamais sondée
    (WAN_GK1, WAN_GK2, "192.168.1.94:51822", "invalide"),
])
def test_meme_site_ou_candidat_douteux_pas_de_sonde(site, ip_locale, cand, motif):
    etat, rep, _ = _declaree(site=site, ip_locale=ip_locale, cand=cand)
    assert rep["jeton"] is None and motif in rep["motif"]
    assert etat["cibles"] == {}
    assert sonde.a_sonder(etat, {}, T0 + 200, ip_locale) == []


# --- émetteur : plafond de fréquence ---------------------------------------------------------------------------------

def test_plafond_une_sonde_par_5_min_par_cible():
    etat, _, _ = _declaree()
    assert sonde.a_sonder(etat, {}, T0 + 30, WAN_GK2) == []                  # la cible n'a pas encore posé sa règle
    dues = sonde.a_sonder(etat, {}, T0 + 100, WAN_GK2)
    assert dues == [{"cle": K_GK1, "nom": "gk1", "ip": WAN_GK1, "port": 51822, "jeton": JETON_A}]
    envois = {K_GK1: {"envoye_a": T0 + 100}}
    assert sonde.a_sonder(etat, envois, T0 + 100 + 299, WAN_GK2) == []
    assert len(sonde.a_sonder(etat, envois, T0 + 100 + 300, WAN_GK2)) == 1
    # jeton renouvelé : le plafond tient quand même (par cible, pas par jeton)
    etat, _, _ = _declaree(etat, maintenant=T0 + 700, jeton=JETON_B)
    assert sonde.a_sonder(etat, {K_GK1: {"envoye_a": T0 + 690}}, T0 + 795, WAN_GK2) == []
    assert sonde.a_sonder(etat, {}, T0 + 700 + sonde.VALIDITE_JETON_S + 1, WAN_GK2) == []   # jeton périmé


def test_emetteur_envoie_une_fois_puis_attend(tmp_path):
    m = _charger("sbx-mesh-sonde")
    sondes, envois = tmp_path / "sondes.json", tmp_path / "envois.json"
    etat, _, _ = _declaree()
    sondes.write_text(json.dumps(etat))
    parties = []
    assert m.emettre(T0 + 100, WAN_GK2, str(sondes), str(envois), lambda c, a: parties.append((c, a))) == 1
    assert parties == [(b"SBXSONDE" + bytes.fromhex(JETON_A), (WAN_GK1, 51822))]
    for t in (160, 220, 399):
        assert m.emettre(T0 + t, WAN_GK2, str(sondes), str(envois), lambda c, a: parties.append((c, a))) == 0
    assert len(parties) == 1
    # sans fichier des sondes (box non maître) : rien
    assert m.emettre(T0, WAN_GK2, str(tmp_path / "absent.json"), str(envois), lambda c, a: 1 / 0) == 0


def test_constater_ip_publique_garde_la_mesure(tmp_path):
    m = _charger("sbx-mesh-sonde")
    f = tmp_path / "ip.json"
    assert m.constater(T0, str(f), constater_ip=lambda: WAN_GK1) == WAN_GK1
    assert json.loads(f.read_text()) == {"ip": WAN_GK1, "constate_a": int(T0)}
    assert m.constater(T0 + 60, str(f), constater_ip=lambda: 1 / 0) == WAN_GK1      # pas de nouvel appel
    assert m.constater(T0 + 1000, str(f), constater_ip=lambda: None) == WAN_GK1     # service injoignable : mesure < 30 min
    assert m.constater(T0 + 2000, str(f), constater_ip=lambda: None) is None


# --- cible : règle nftables -----------------------------------------------------------------------------------------

def test_regle_nft_confinee_au_module():
    r = sonde.regles_nft(51822, JETON_A)
    tables = set(re.findall(r"table inet (\S+)", r)) | set(re.findall(r"table (?!inet)(\S+)", r))
    assert tables == {"secubox_p2p_sonde"}
    assert "flush ruleset" not in r and "policy accept" in r
    marqueur = "0x" + b"SBXSONDE".hex()
    assert f"udp dport 51822 @th,64,64 {marqueur} @th,128,64 0x{JETON_A} counter name sonde_jeton drop" in r
    assert f"udp dport 51822 @th,64,64 {marqueur} counter name sonde_marquees drop" in r
    # aucune règle n'accepte ni n'ouvre quoi que ce soit : seules les sondes marquées sont jetées
    regles = [ligne.strip() for ligne in r.splitlines() if "dport" in ligne]
    assert len(regles) == 2 and all(ligne.endswith(" drop") and marqueur in ligne for ligne in regles)
    assert r.index("sonde_jeton drop") < r.index("sonde_marquees drop")
    sans = sonde.regles_nft(51822, None)
    assert "sonde_jeton drop" not in sans and "sonde_marquees drop" in sans
    for port, jeton in ((0, None), (70000, None), ("51822", None), (51822, "x; flush ruleset")):
        with pytest.raises(ValueError):
            sonde.regles_nft(port, jeton)


@pytest.mark.skipif(shutil.which("nft") is None, reason="nft absent")
def test_regle_nft_acceptee_par_nft(tmp_path):
    f = tmp_path / "sonde.nft"
    f.write_text(sonde.regles_nft(51822, JETON_A))
    r = subprocess.run(["nft", "-c", "-f", str(f)], capture_output=True, text=True, timeout=10, check=False)
    if r.returncode != 0 and ("Operation not permitted" in r.stderr or "cache" in r.stderr.lower()):
        pytest.skip("nft -c exige des droits ici")
    assert r.returncode == 0, r.stderr


def test_compteur_lu_dans_la_sortie_json_de_nft():
    doc = {"nftables": [{"metainfo": {}}, {"counter": {"family": "inet", "name": "sonde_jeton",
                                                         "table": "secubox_p2p_sonde", "packets": 3, "bytes": 132}}]}
    assert sonde.paquets_compteur(doc, "sonde_jeton") == 3
    autre = {"nftables": [{"counter": {"name": "sonde_jeton", "table": "autre_table", "packets": 9}}]}
    assert sonde.paquets_compteur(autre, "sonde_jeton") == 0
    assert sonde.paquets_compteur(None, "sonde_jeton") == 0


def test_jetons_recus_frais_seulement():
    doc = {"recues": {JETON_A: T0 - 30, JETON_B: T0 - sonde.VALIDITE_JETON_S - 1, "mauvais": T0}}
    assert sonde.recues_fraiches(doc, T0) == [JETON_A]


# --- publication : la preuve « sonde » côté /master-link/pairs ---------------------------------------------------------

def _etat_maitre():
    return {"role": "master", "peers": [
        {"public_key": K_GK3, "allowed_ips": "10.10.0.5/32", "mesh_ip": "10.10.0.5", "name": "gk3",
         "endpoint": "192.168.1.9:51822"},
        {"public_key": K_GK1, "allowed_ips": "10.10.0.8/32", "mesh_ip": "10.10.0.8", "name": "gk1",
         "endpoint": "192.168.1.94:51822"}]}


def test_liste_publie_la_preuve_sonde_pour_gk1():
    eps = {K_GK3: "192.168.1.9:51822", K_GK1: WAN_GK1 + ":59631"}
    etat, _, _ = _declaree()
    etat, _, _ = _declaree(etat, recus=[JETON_A], maintenant=T0 + 300)
    liste = pd.liste_publiable(_etat_maitre(), {K_GK3: T0, K_GK1: T0}, T0 + 310, endpoints=eps, sondes=etat)
    gk1 = next(p for p in liste if p["nom"] == "gk1")
    assert gk1["site"] == WAN_GK1 and gk1["endpoint_public"] == CAND_GK1
    assert gk1["preuve"] == "sonde" and gk1["prouve_a"] == int(T0 + 300)
    gk3 = next(p for p in liste if p["nom"] == "gk3")
    assert "endpoint_public" not in gk3 and "preuve" not in gk3
    # la preuve « port » reste valable et prime
    eps2 = dict(eps, **{K_GK1: CAND_GK1})
    gk1 = next(p for p in pd.liste_publiable(_etat_maitre(), {K_GK3: T0, K_GK1: T0}, T0 + 310, endpoints=eps2)
               if p["nom"] == "gk1")
    assert gk1["endpoint_public"] == CAND_GK1 and gk1["preuve"] == "port"
    # le pair choisit alors l'endpoint public pour gk1 (autre site)
    brute = [{"name": p["nom"], "public_key": p["cle_publique"], "mesh_ip": p["mesh_ip"], "site": p.get("site"),
              "endpoint_lan": p.get("endpoint_lan"), "endpoint_public": p.get("endpoint_public")} for p in liste]
    choix = pd.choisir_endpoints(brute, K_GK3)
    assert [(c["nom"], c["endpoint"], c["voie"]) for c in choix["choix"]] == [("gk1", CAND_GK1, "public")]


# --- route POST /master-link/sonde ------------------------------------------------------------------------------------

JETON_PAIR = "a" * 64


@pytest.fixture
def client(tmp_path, monkeypatch):
    f = tmp_path / "pair.token"
    f.write_text(JETON_PAIR + "\n")
    monkeypatch.setenv("SBX_P2P_PAIR_TOKEN", str(f))
    monkeypatch.setenv("SECUBOX_TABLEAU_DE_BORD", "0")
    monkeypatch.setenv("SBX_SONDES", str(tmp_path / "sondes.json"))
    monkeypatch.setenv("SBX_AUDIT", str(tmp_path / "audit.log"))
    monkeypatch.setenv("SBX_P2P_CONFIG", str(tmp_path / "p2p.toml"))
    monkeypatch.setattr(main, "get_wg_mesh_config", _etat_maitre)
    ep = tmp_path / "ep.json"
    ep.write_text(json.dumps({"written_at": time.time(), "endpoints": {K_GK1: WAN_GK1 + ":59631",
                                                                      K_GK3: "192.168.1.9:51822"}}))
    monkeypatch.setattr(pd, "ENDPOINTS_CHEMIN", str(ep))
    ip = tmp_path / "ip.json"
    ip.write_text(json.dumps({"ip": WAN_GK2, "constate_a": time.time()}))
    monkeypatch.setattr(sonde, "IP_PUBLIQUE_CHEMIN", str(ip))
    c = TestClient(main.app)
    c.tmp = tmp_path
    return c


def _h(ip):
    return {"X-SecuBox-Pair": JETON_PAIR, "X-SecuBox-Enrol-IP": ip}


def test_route_declare_puis_prouve(client):
    r = client.post("/master-link/sonde", json={"candidat": CAND_GK1, "recus": []}, headers=_h("10.10.0.8"))
    assert r.status_code == 200, r.text
    jeton = r.json()["jeton"]
    assert sonde.jeton_valide(jeton)
    r = client.post("/master-link/sonde", json={"candidat": CAND_GK1, "recus": [jeton]}, headers=_h("10.10.0.8"))
    assert r.status_code == 200
    preuve = sonde.preuve_publiable(json.loads((client.tmp / "sondes.json").read_text()), K_GK1, time.time())
    assert preuve["endpoint_public"] == CAND_GK1 and preuve["preuve"] == "sonde"
    audit = [json.loads(x) for x in (client.tmp / "audit.log").read_text().splitlines()]
    assert [(a["evenement"], a["pair"], a["resultat"]) for a in audit] == [("automesh_preuve_endpoint", "gk1", "prouve")]
    assert jeton not in (client.tmp / "audit.log").read_text()          # jamais de jeton dans l'audit


def test_route_meme_site_pas_de_jeton(client):
    r = client.post("/master-link/sonde", json={"candidat": WAN_GK2 + ":51822"}, headers=_h("10.10.0.5"))
    assert r.status_code == 200 and r.json()["jeton"] is None


@pytest.mark.parametrize("entetes", [
    {},                                                                      # rien
    {"X-SecuBox-Enrol-IP": "10.10.0.8"},                                      # sans le jeton de l'écouteur 7331
    {"X-SecuBox-Pair": "b" * 64, "X-SecuBox-Enrol-IP": "10.10.0.8"},          # jeton faux
    {"X-SecuBox-Pair": JETON_PAIR, "X-SecuBox-Enrol-IP": "192.168.1.94"},     # hors maillage
    {"X-SecuBox-Pair": JETON_PAIR},                                           # adresse inconnue
])
def test_route_garde_pair(client, entetes):
    r = client.post("/master-link/sonde", json={"candidat": CAND_GK1}, headers=entetes)
    assert r.status_code in (401, 403)


def test_route_pair_inconnu_et_desactivation(client):
    assert client.post("/master-link/sonde", json={"candidat": CAND_GK1}, headers=_h("10.10.0.99")).status_code == 404
    (client.tmp / "p2p.toml").write_text("[automesh]\nsonde = false\n")
    r = client.post("/master-link/sonde", json={"candidat": CAND_GK1}, headers=_h("10.10.0.8"))
    assert r.json()["jeton"] is None


# --- pair : déclaration par secubox-maillage-pairs -----------------------------------------------------------------------

def test_pair_declare_candidat_et_jetons_recus(tmp_path, monkeypatch):
    from http.server import BaseHTTPRequestHandler, HTTPServer
    import threading
    recu = []

    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            recu.append((self.path, json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
            corps = json.dumps({"version": 1, "jeton": JETON_B, "motif": None}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(corps)))
            self.end_headers()
            self.wfile.write(corps)

        def log_message(self, *a):
            pass
    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        monkeypatch.setenv("SBX_PAIRS_MAITRE_URL", "http://127.0.0.1:%d" % srv.server_port)
        (tmp_path / "ip.json").write_text(json.dumps({"ip": WAN_GK1, "constate_a": time.time()}))
        (tmp_path / "recues.json").write_text(json.dumps({"recues": {JETON_A: time.time() - 20}}))
        monkeypatch.setenv("SBX_SONDE_IP", str(tmp_path / "ip.json"))
        monkeypatch.setenv("SBX_SONDE_RECUES", str(tmp_path / "recues.json"))
        monkeypatch.setenv("SBX_SONDE_ATTENDUE", str(tmp_path / "attendue.json"))
        ld = importlib.machinery.SourceFileLoader("sbx_maillage_pairs_sonde", str(RACINE / "sbin" / "secubox-maillage-pairs"))
        spec = importlib.util.spec_from_loader(ld.name, ld)
        m = importlib.util.module_from_spec(spec)
        ld.exec_module(m)
        assert m.declarer_sonde({"listen_port": 51822}, "10.10.0.1") == JETON_B
        assert recu == [("/api/v1/p2p/master-link/sonde", {"candidat": CAND_GK1, "recus": [JETON_A]})]
        assert json.loads((tmp_path / "attendue.json").read_text()) == {"jeton": JETON_B}
    finally:
        srv.shutdown()
        srv.server_close()
