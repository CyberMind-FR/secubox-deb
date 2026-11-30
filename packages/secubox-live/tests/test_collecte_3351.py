# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""secubox-live (#3351) : le collecteur agrège des sources existantes sans jamais publier d'adresse, de compte ni de secret."""
import gzip
import json
import re
import sqlite3
import sys
import time
from pathlib import Path

ICI = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ICI))

from live import collecte as C  # noqa: E402

MAINTENANT = 1793440000  # 2026-10-31


def _pilotage(tmp: Path) -> Path:
    db = tmp / "pilotage.db"
    cx = sqlite3.connect(db)
    cx.executescript("""
    CREATE TABLE boites(cle TEXT PRIMARY KEY, nom TEXT NOT NULL, adresse TEXT NOT NULL, reseau TEXT NOT NULL, client TEXT,
      abonnement TEXT, agent_version TEXT NOT NULL DEFAULT '', vu_le INTEGER NOT NULL, inventaire_le INTEGER,
      inventaire_partiel INTEGER NOT NULL DEFAULT 0, boot_id TEXT NOT NULL DEFAULT '');
    CREATE TABLE inventaire(cle TEXT NOT NULL, chemin TEXT NOT NULL, valeur_json TEXT NOT NULL, releve_le INTEGER NOT NULL,
      tronque INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(cle, chemin));
    """)
    cx.execute("INSERT INTO boites(cle,nom,adresse,reseau,vu_le) VALUES('maillage:gk4','gk4','10.10.0.9','maillage',?)",
               (MAINTENANT - 30,))
    cx.execute("INSERT INTO boites(cle,nom,adresse,reseau,vu_le) VALUES('maillage:gk5','gk5','10.10.0.10','maillage',?)",
               (MAINTENANT - 3600,))
    for chemin, v in (("Device.DeviceInfo.ModelName", "Raspberry Pi 400 Rev 1.0"),
                      ("Device.DeviceInfo.MemoryStatus.Total", 3881000),
                      ("Device.DeviceInfo.MemoryStatus.Free", 1940500),
                      ("Device.DeviceInfo.ProcessStatus.CPUUsage", 7),
                      ("Device.DeviceInfo.UpTime", 93600),
                      ("Device.X_SECUBOX_Pilotage.Interface", "distante")):
        cx.execute("INSERT INTO inventaire VALUES('maillage:gk4',?,?,?,0)", (chemin, json.dumps(v), MAINTENANT - 30))
    cx.commit()
    cx.close()
    return db


def _menaces(tmp: Path) -> Path:
    log = tmp / "waf-threats.log"
    lignes = []
    for i, (cat, action) in enumerate((("sqli", "block"), ("scanner:nikto", "block"), ("scanner:nuclei", "detect"),
                                       ("bruteforce", "ban"), ("sqli", "block"))):
        lignes.append(json.dumps({"timestamp": time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(MAINTENANT - 60 * (i + 1))),
                                  "client_ip": "203.0.113.%d" % (i + 1), "host": "hall.gk2.secubox.in",
                                  "category": cat, "action": action, "user_agent": "x"}))
    log.write_text("\n".join(lignes) + "\n")
    return log


def _vhosts(tmp: Path) -> Path:
    f = tmp / "vhost_stats.json"
    jours = {"2026-10-30": {"hall.gk2.secubox.in": {"visites": 40, "requetes": 300, "ips": ["198.51.100.4"],
                                                    "pays": {"FR": 30, "DE": 5}}},
             "2026-10-31": {"hall.gk2.secubox.in": {"visites": 12, "requetes": 90, "ips": ["198.51.100.9"],
                                                    "pays": {"FR": 10, "BE": 2}}}}
    f.write_text(json.dumps({"version": 2, "jours": jours, "cumul": {}}))
    return f


def _sources(tmp: Path) -> C.Sources:
    conf = tmp / "live.toml"
    conf.write_text('mise_en_production = "2026-03-01"\nnoeuds_publics = ["gk2", "gk4", "gk5"]\n'
                    '[roles]\ngk2 = "maître"\ngk4 = "banc"\n'
                    '[[feuille_de_route]]\nnom = "Alpha 20"\netat = "bientôt"\n')
    return C.Sources(pilotage_db=_pilotage(tmp), menaces=[_menaces(tmp)], vhost_stats=_vhosts(tmp), etat_cartes=tmp / "cartes-etat.json",
                     bans=tmp / "absent-bans.jsonl", haproxy_toml=tmp / "absent.toml",
                     configuration=conf, github_cache=tmp / "github.json", geoip=[], local_nom="gk2",
                     etat_menaces=tmp / "menaces-etat.json", etat_visites=tmp / "visites-etat.json")


def test_noeuds_issus_du_pilotage_sans_adresse(tmp_path):
    etat = C.collecter(_sources(tmp_path), maintenant=MAINTENANT, reseau=False)
    noms = {n["nom"]: n for n in etat["noeuds"]}
    assert noms["gk4"]["etat"] == "interface distante" and noms["gk4"]["materiel"] == "Raspberry Pi 400 Rev 1.0"
    assert noms["gk4"]["memoire"] == 50 and noms["gk4"]["cpu"] == 7 and noms["gk4"]["role"] == "banc"
    assert noms["gk4"]["marche"] == "en marche depuis 1 jour" and "uptime_s" not in noms["gk4"]
    assert noms["gk5"]["etat"] == "hors ligne"
    assert "gk2" in noms                                     # le maître lui-même, relevé localement
    assert etat["tuiles"]["noeuds_en_ligne"] == 2 and etat["tuiles"]["noeuds_total"] == 3


def test_jamais_d_adresse_ni_de_secret_dans_l_etat(tmp_path):
    etat = C.collecter(_sources(tmp_path), maintenant=MAINTENANT, reseau=False)
    texte = json.dumps(etat)
    assert not re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", texte), texte
    assert "client_ip" not in texte and "ips" not in json.dumps(etat.get("histo"))
    assert "user_agent" not in texte


def test_garde_finale_retire_toute_adresse():
    sale = {"a": "vu depuis 10.0.0.1", "b": ["2001:db8::1", "ok"], "c": {"d": "fe80::1%eth0"}}
    propre = C.nettoyer(sale)
    assert "10.0.0.1" not in json.dumps(propre) and "2001:db8" not in json.dumps(propre) and "fe80" not in json.dumps(propre)


def test_garde_ne_retire_pas_les_heures():
    assert C.nettoyer({"le": "2026-10-31T08:30:00Z", "t": "il y a 1 h"}) == {"le": "2026-10-31T08:30:00Z", "t": "il y a 1 h"}


def test_menaces_par_categorie_et_heure(tmp_path):
    etat = C.collecter(_sources(tmp_path), maintenant=MAINTENANT, reseau=False)
    cats = {m["categorie"]: m["n"] for m in etat["menaces"]}
    assert cats == {"sqli": 2, "scanner": 2, "bruteforce": 1}
    assert etat["tuiles"]["menaces_24h"] == 5 and etat["tuiles"]["bloquees_24h"] == 4
    assert sum(p["bloquees"] for p in etat["waf_heure"]) == 4 and len(etat["waf_heure"]) == 60


def test_historique_et_dates_reelles(tmp_path):
    etat = C.collecter(_sources(tmp_path), maintenant=MAINTENANT, reseau=False)
    assert etat["production"] == {"depuis": "2026-03-01", "historique_depuis": "2026-10-30"}
    jours = {h["jour"]: h for h in etat["histo"]}
    assert jours["2026-10-30"]["visites"] == 40 and jours["2026-10-31"]["attaques"] == 5
    assert etat["cartes"]["visiteurs"][0] == {"code": "FR", "n": 40}


def test_source_absente_reste_nulle(tmp_path):
    etat = C.collecter(_sources(tmp_path), maintenant=MAINTENANT, reseau=False)
    assert "dpi" not in etat and etat["tuiles"]["bans_actifs"] is None and etat["tuiles"]["sites_publies"] is None
    assert etat["tuiles"]["disponibilite_30j"] is None and etat["dev"] is None
    assert etat["cartes"]["attaques"] is None                 # pas de base GeoIP : jamais de pays inventé


def test_ecriture_atomique(tmp_path):
    cible = tmp_path / "live" / "etat.json"
    C.ecrire(cible, {"version": 1})
    assert json.loads(cible.read_text()) == {"version": 1} and oct(cible.stat().st_mode & 0o777) == "0o644"


def test_seuls_les_noeuds_publics_sont_publies(tmp_path):
    s = _sources(tmp_path)
    s.configuration.write_text('noeuds_publics = ["gk4"]\n')
    etat = C.collecter(s, maintenant=MAINTENANT, reseau=False)
    assert [n["nom"] for n in etat["noeuds"]] == ["gk4"] and etat["tuiles"]["noeuds_total"] == 1
    s.configuration.write_text("")
    etat = C.collecter(s, maintenant=MAINTENANT, reseau=False)
    assert etat["noeuds"] == [] and "gk5" not in json.dumps(etat)          # liste vide : aucun nœud publié


def test_marche_par_classe_jamais_l_uptime_exact():
    assert C.marche(3600) == "redémarré il y a moins de 24 h"
    assert C.marche(93600) == "en marche depuis 1 jour"
    assert C.marche(20 * 86400) == "en marche depuis 3 semaines"
    assert C.marche(None) is None


def test_aucun_dpi_publie(tmp_path):
    assert C.CHAMPS[""].isdisjoint({"dpi", "usages", "appareils"})


def test_pilotage_lisible_avec_shm_en_lecture_seule(tmp_path):
    # Le profil AppArmor n'accorde que rk sur -shm : mode=ro doit suffire, même -shm non inscriptible.
    db = tmp_path / "p.db"
    w = sqlite3.connect(db)
    w.execute("PRAGMA journal_mode=WAL")
    w.execute("CREATE TABLE t (x)")
    w.execute("INSERT INTO t VALUES (1)")
    w.commit()
    shm = Path(str(db) + "-shm")
    assert shm.exists()
    shm.chmod(0o444)
    Path(str(db) + "-wal").chmod(0o444)
    try:
        r = sqlite3.connect(f"file:{db}?mode=ro", uri=True, timeout=5)
        assert r.execute("SELECT x FROM t").fetchall() == [(1,)]
        r.close()
    finally:
        shm.chmod(0o644)
        w.close()


def _ligne(ts, cat="sqli", action="block", ip="203.0.113.7"):
    return json.dumps({"timestamp": time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(ts)), "client_ip": ip,
                       "category": cat, "action": action}) + "\n"


def _rotations(tmp: Path) -> C.Sources:
    """Journal tourné comme logrotate (delaycompress) : .3.gz (J-3), .2.gz (J-2), .1 en clair (J-1), courant (J)."""
    s = _sources(tmp)
    log = tmp / "waf-threats.log"
    j = 86400
    with gzip.open(tmp / "waf-threats.log.3.gz", "wt") as f:
        f.write(_ligne(MAINTENANT - 3 * j) * 4)
    with gzip.open(tmp / "waf-threats.log.2.gz", "wt") as f:
        f.write(_ligne(MAINTENANT - 2 * j) * 3)
    (tmp / "waf-threats.log.1").write_text(_ligne(MAINTENANT - j) * 2)
    log.write_text(_ligne(MAINTENANT - 60))
    s.menaces = [log, tmp / "waf-threats.log.1"]
    s.configuration.write_text("")
    return s


def test_rattrapage_des_rotations_gz_au_premier_passage(tmp_path):
    s = _rotations(tmp_path)
    etat = C.collecter(s, maintenant=MAINTENANT, reseau=False)
    att = {h["jour"]: h["attaques"] for h in etat["histo"]}
    assert att == {"2026-10-28": 4, "2026-10-29": 3, "2026-10-30": 2, "2026-10-31": 1}
    # second passage : rien de recompté
    etat = C.collecter(s, maintenant=MAINTENANT + 60, reseau=False)
    assert {h["jour"]: h["attaques"] for h in etat["histo"]} == att


def test_rattrapage_si_l_etat_ne_couvre_pas_les_journaux(tmp_path):
    s = _rotations(tmp_path)
    # état d'une version précédente : ne connaît que le courant, depuis le 31
    log = s.menaces[0]
    s.etat_menaces.write_text(json.dumps({"version": 1, "jours": {"2026-10-31": {"total": 1, "bloq": 1, "bans": 0}},
                                          "heures": {}, "minutes": {},
                                          "positions": {str(log.stat().st_ino): log.stat().st_size}}))
    etat = C.collecter(s, maintenant=MAINTENANT, reseau=False)
    assert {h["jour"]: h["attaques"] for h in etat["histo"]}["2026-10-28"] == 4
    assert {h["jour"]: h["attaques"] for h in etat["histo"]}["2026-10-31"] == 1          # pas de double compte


def test_jours_conserves_apres_rotation_et_bornes(tmp_path):
    s = _rotations(tmp_path)
    C.collecter(s, maintenant=MAINTENANT, reseau=False)
    for gz in tmp_path.glob("*.gz"):
        gz.unlink()                                                                         # sortis de la rotation
    etat = C.collecter(s, maintenant=MAINTENANT + 60, reseau=False)
    assert {h["jour"]: h["attaques"] for h in etat["histo"]}["2026-10-28"] == 4
    vieux = json.loads(s.etat_menaces.read_text())
    vieux["jours"].update({"%d-%02d-%02d" % (a, m, d): {"total": 1} for a in (2024, 2025) for m in range(1, 13) for d in range(1, 29)})
    s.etat_menaces.write_text(json.dumps(vieux))
    C.collecter(s, maintenant=MAINTENANT + 120, reseau=False)
    assert len(json.loads(s.etat_menaces.read_text())["jours"]) == C.JOURS_MAX


def test_jours_non_mesures_sont_nuls_jamais_zero(tmp_path):
    s = _sources(tmp_path)                       # visites depuis le 30, menaces seulement le 31
    etat = C.collecter(s, maintenant=MAINTENANT, reseau=False)
    h = {x["jour"]: x for x in etat["histo"]}
    assert h["2026-10-30"]["visites"] == 40 and h["2026-10-30"]["attaques"] is None
    assert h["2026-10-31"]["attaques"] == 5 and h["2026-10-30"]["bans"] is None


def _bans(tmp: Path, lignes) -> Path:
    f = tmp / "bans.jsonl"
    f.write_text("".join(json.dumps(x) + "\n" for x in lignes))
    return f


def test_bans_par_jour_et_actifs_depuis_le_journal_de_bans(tmp_path):
    s = _sources(tmp_path)
    j = 86400
    s.bans = _bans(tmp_path, [
        {"ip": "203.0.113.1", "cat": "leurre", "at": MAINTENANT - 2 * j, "exp": MAINTENANT - j, "action": "ban"},   # échu
        {"ip": "203.0.113.2", "cat": "sqli", "at": MAINTENANT - 2 * j, "exp": 0, "action": "ban"},                  # actif
        {"ip": "203.0.113.3", "cat": "sqli", "at": MAINTENANT - 600, "exp": MAINTENANT + j, "action": "ban"},       # actif
        {"ip": "203.0.113.4", "cat": "sqli", "at": MAINTENANT - 500, "exp": 0, "action": "ban"},
        {"ip": "203.0.113.4", "cat": "", "at": MAINTENANT - 400, "exp": 0, "action": "unban"},                     # levé
    ])
    etat = C.collecter(s, maintenant=MAINTENANT, reseau=False)
    assert etat["tuiles"]["bans_actifs"] == 2
    h = {x["jour"]: x["bans"] for x in etat["histo"]}
    assert h["2026-10-29"] == 2 and h["2026-10-30"] == 0 and h["2026-10-31"] == 2
    assert "203.0.113" not in json.dumps(etat) and "203.0.113" not in s.etat_menaces.read_text()
    # incrémental : un unban ajouté plus tard
    with s.bans.open("a") as f:
        f.write(json.dumps({"ip": "203.0.113.3", "at": MAINTENANT + 30, "exp": 0, "action": "unban"}) + "\n")
    etat = C.collecter(s, maintenant=MAINTENANT + 60, reseau=False)
    assert etat["tuiles"]["bans_actifs"] == 1 and {x["jour"]: x["bans"] for x in etat["histo"]}["2026-10-31"] == 2


def test_bans_compactage_par_rename_3816(tmp_path, monkeypatch):
    """sbxwaf compacte bans.jsonl par rename (#3816) : identité lue sur le descripteur ouvert (un stat périmé du chemin
    ne fait pas lire le nouveau fichier à la position de l'ancien), jours déjà comptés gardés, actifs recalculés."""
    import os
    s = _sources(tmp_path)
    j = 86400
    anciens = [{"ip": f"203.0.113.{i}", "cat": "x", "at": MAINTENANT - 2 * j, "exp": MAINTENANT - j, "action": "ban"}
               for i in range(40)]
    actif = {"ip": "198.51.100.1", "cat": "leurre", "at": MAINTENANT - 600, "exp": MAINTENANT + j, "action": "ban"}
    s.bans = _bans(tmp_path, anciens + [actif])
    etat = C.collecter(s, maintenant=MAINTENANT, reseau=False)
    assert etat["tuiles"]["bans_actifs"] == 1
    perime = os.stat(s.bans)
    # compactage : les 40 vieux bans partent en archive ; le nouveau fichier est plus long que la position lue
    nouveaux = [actif] + [{"ip": f"198.51.100.{i}", "cat": "y", "at": MAINTENANT - 300, "exp": MAINTENANT + j,
                           "action": "ban"} for i in range(2, 80)]
    tmp = tmp_path / "bans.jsonl.tmp-1"
    tmp.write_text("".join(json.dumps(x) + "\n" for x in nouveaux))
    os.rename(tmp, s.bans)
    vrai_stat = os.stat
    monkeypatch.setattr(C.os, "stat", lambda p, *a, **k: perime if str(p) == str(s.bans) else vrai_stat(p, *a, **k))
    etat = C.collecter(s, maintenant=MAINTENANT + 60, reseau=False)
    h = {x["jour"]: x["bans"] for x in etat["histo"]}
    assert etat["tuiles"]["bans_actifs"] == 79
    assert h["2026-10-29"] == 40 and h["2026-10-31"] == 79


def test_sans_journal_de_bans_rien_n_est_invente(tmp_path):
    etat = C.collecter(_sources(tmp_path), maintenant=MAINTENANT, reseau=False)
    assert etat["tuiles"]["bans_actifs"] is None and all(x["bans"] is None for x in etat["histo"])


def test_visites_persistees_au_dela_des_30_jours_de_la_source(tmp_path):
    s = _sources(tmp_path)
    C.collecter(s, maintenant=MAINTENANT, reseau=False)
    d = json.loads(s.vhost_stats.read_text())
    del d["jours"]["2026-10-30"]                                   # sorti de la fenêtre glissante de secubox-metrics
    d["jours"]["2026-10-31"]["hall.gk2.secubox.in"]["visites"] = 20
    s.vhost_stats.write_text(json.dumps(d))
    h = {x["jour"]: x for x in C.collecter(s, maintenant=MAINTENANT + 60, reseau=False)["histo"]}
    assert h["2026-10-30"]["visites"] == 40 and h["2026-10-31"]["visites"] == 20
    e = json.loads(s.etat_visites.read_text())
    assert e["jours"]["2026-10-30"]["pays"] == {"FR": 30, "DE": 5} and "198.51.100" not in s.etat_visites.read_text()
    assert oct(s.etat_visites.stat().st_mode & 0o777) == "0o600"


def test_visites_bornees_et_nulles_avant_la_premiere_mesure(tmp_path):
    s = _sources(tmp_path)
    s.etat_visites.write_text(json.dumps({"version": 1, "jours": {"%d-%02d-%02d" % (a, m, j): {"visites": 1}
                                          for a in (2024, 2025) for m in range(1, 13) for j in range(1, 29)}}))
    C.collecter(s, maintenant=MAINTENANT, reseau=False)
    assert len(json.loads(s.etat_visites.read_text())["jours"]) == C.JOURS_MAX
    s2 = _sources(tmp_path / "b") if (tmp_path / "b").mkdir() is None else None
    s2.menaces[0].write_text(_ligne(MAINTENANT - 5 * 86400))   # attaque avant la première visite mesurée
    h = {x["jour"]: x for x in C.collecter(s2, maintenant=MAINTENANT, reseau=False)["histo"]}
    assert h["2026-10-26"]["visites"] is None


def test_noeud_hors_ligne_sans_mesure_perimee(tmp_path):
    # #3933 : le dernier relevé d'un nœud muet n'est pas une mesure actuelle
    src = _sources(tmp_path)
    cx = sqlite3.connect(src.pilotage_db)
    for chemin, v in (("Device.DeviceInfo.ProcessStatus.CPUUsage", 96), ("Device.DeviceInfo.MemoryStatus.Total", 1000),
                      ("Device.DeviceInfo.MemoryStatus.Free", 40), ("Device.DeviceInfo.UpTime", 93600)):
        cx.execute("INSERT INTO inventaire VALUES('maillage:gk5',?,?,?,0)", (chemin, json.dumps(v), MAINTENANT - 3600))
    cx.commit()
    cx.close()
    n = {x["nom"]: x for x in C.noeuds(src, MAINTENANT, {}, {})}
    assert n["gk5"]["etat"] == "hors ligne" and n["gk5"]["cpu"] is None and n["gk5"]["memoire"] is None and n["gk5"]["marche"] is None
    assert n["gk4"]["cpu"] == 7 and n["gk4"]["memoire"] == 50


def test_sites_publies_sans_les_vhosts_hors_waf(tmp_path):
    # #3933 : la page dit « derrière le pare-feu » : un vhost waf_bypass ou désactivé n'en est pas
    src = _sources(tmp_path)
    src.haproxy_toml = tmp_path / "h.toml"
    src.haproxy_toml.write_text('[vhosts.a]\ndomain="a"\n[vhosts.b]\nwaf_bypass = true\n[vhosts.c]\nwaf_bypass = false\n'
                                '[vhosts.d]\nenabled = false\n[vhosts.e]\nwaf_bypass = "true"\n')
    assert C.sites_publies(src) == 2


# ------------------------------------------------------------------------------------------------ passé récent (#3945)

def test_cartes_passe_un_releve_toutes_les_dix_minutes_borne(tmp_path):
    src = _sources(tmp_path)
    for i in range(200):                                     # une collecte par minute
        e = C.collecter(src, MAINTENANT + 60 * i, reseau=False)
        p = e["cartes_passe"]
        assert len(p) <= C.PASSE_MAX
        assert all(MAINTENANT + 60 * i - C.PASSE_AGE_S < x["genere_le"] < e["genere_le"] for x in p)
        assert all(b["genere_le"] - a["genere_le"] >= C.PASSE_PAS_S - 30 for a, b in zip(p, p[1:]))
    assert len(p) == C.PASSE_MAX
    assert set(p[0]) == {"genere_le", "attaques", "visiteurs", "tuiles"} and set(p[0]["tuiles"]) == set(C.PASSE_TUILES)
    assert p[0]["visiteurs"][0] == {"code": "FR", "n": 40} and p[0]["attaques"] is None      # pas de base GeoIP : non mesuré
    assert len(json.dumps(p)) < 20_000
    assert oct(src.etat_cartes.stat().st_mode & 0o777) == "0o600"


def test_cartes_passe_sans_adresse_et_etat_douteux(tmp_path):
    src = _sources(tmp_path)
    src.etat_cartes.write_text(json.dumps({"version": 1, "releves": [
        {"genere_le": MAINTENANT - 700, "attaques": [{"code": "FR", "n": 3, "ip": "203.0.113.7"}, {"code": "<b>", "n": 1}, {"code": "DE", "n": "9"}, 4],
         "visiteurs": "203.0.113.9", "tuiles": {"bans_actifs": 5, "requetes_24h": "x", "ip": "203.0.113.8"}, "secret": "x"},
        {"genere_le": MAINTENANT + 50, "attaques": []}, {"genere_le": MAINTENANT - 90000}, {"genere_le": True}, None, "x"]}))
    e = C.collecter(src, MAINTENANT, reseau=False)
    assert e["cartes_passe"] == [{"genere_le": MAINTENANT - 700, "attaques": [{"code": "FR", "n": 3}], "visiteurs": None,
                                  "tuiles": {"requetes_24h": None, "menaces_24h": None, "bloquees_24h": None, "bans_actifs": 5}}]
    assert "203.0.113" not in json.dumps(e)
    for brut in ("{pas du json", "[]", '{"releves": 3}'):
        src.etat_cartes.write_text(brut)
        assert C.collecter(src, MAINTENANT, reseau=False)["cartes_passe"] == []


def test_cartes_passe_booleens_refuses_et_ecriture_impossible(tmp_path, monkeypatch):
    src = _sources(tmp_path)
    src.etat_cartes.write_text(json.dumps({"releves": [{"genere_le": MAINTENANT - 700, "attaques": [{"code": "FR", "n": True}, {"code": "DE", "n": 2}],
                                                        "visiteurs": [], "tuiles": {"bans_actifs": True}}]}))

    def plein(*a, **k):
        raise OSError(28, "plein")
    monkeypatch.setattr(C, "ecrire", plein)
    p = C.cartes_passe(src, MAINTENANT, {}, {})
    assert [x["genere_le"] for x in p] == [MAINTENANT - 700]                       # le passé valide reste publié
    assert p[0]["attaques"] == [{"code": "DE", "n": 2}] and p[0]["tuiles"]["bans_actifs"] is None


def test_cpu_entier_et_etat_sans_le_banc_4100(tmp_path, monkeypatch):
    """#4100 : pourcentage entier borné ; le maître mesure son processeur (pas sa charge) ; une box de banc éteinte ne
    dégrade pas l'état du réseau, une box en service éteinte si."""
    assert C._pct(46.110238967381825) == 46 and C._pct(140) == 100 and C._pct(-3) == 0
    assert C._pct(None) is None and C._pct(True) is None
    monkeypatch.setattr(C, "_cpu_local", lambda pause=0.5: 12)
    src = _sources(tmp_path)
    etat = C.collecter(src, maintenant=MAINTENANT, reseau=False)
    noms = {n["nom"]: n for n in etat["noeuds"]}
    assert noms["gk2"]["cpu"] == 12
    assert noms["gk5"]["etat"] == "hors ligne" and etat["etat_global"] == "degrade"     # gk5 sans rôle : en service
    src.configuration.write_text(src.configuration.read_text().replace('gk4 = "banc"\n', 'gk4 = "banc"\ngk5 = "banc"\n'))
    assert C.collecter(src, maintenant=MAINTENANT, reseau=False)["etat_global"] == "ok"


def test_cpu_local_mesure_reelle():
    v = C._cpu_local(0.05)
    assert v is None or 0 <= v <= 100
