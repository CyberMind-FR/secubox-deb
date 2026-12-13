# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4634, 0.15.0 : bouton de réglage du relais Tor (API + ctl root en double tampon) et bouton de rejeu.
Aucun relais réel, aucun serveur : tout se passe dans des dossiers temporaires."""
import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

PKG = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PKG))
sys.path.insert(0, str(PKG.parents[1] / "common"))
from sas_banc import reglage as rg  # noqa: E402
from sas_banc.clone import lire_c2  # noqa: E402
from secubox_core.auth import require_jwt, require_lecture  # noqa: E402

_spec = importlib.util.spec_from_file_location("sas_banc_api_relais", PKG / "api" / "main.py")
main = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(main)
ID = "20261208120000-0123abcd"
BASE = (PKG / "conf/sas-banc.toml").read_text(encoding="utf-8")
C2 = "203.0.113.9"  # documentation (TEST-NET-3) : jamais publique pour ipaddress
PUBLIC = "8.8.4.4:6667"


# ------------------------------------------------------------------ validation et masquage
@pytest.mark.parametrize("v,ok", [("8.8.4.4:6667", True), ("203.0.113.9:80", False), ("10.0.0.1:80", False),
                                  ("127.0.0.1:80", False), ("8.8.4.4:0", False), ("8.8.4.4:70000", False),
                                  ("8.8.4.4", False), ("exemple.org:80", False), ("08.8.4.4:80", False),
                                  ("[2001:db8::1]:80", False), ("8.8.4.4:80;rm", False), (None, False)])
def test_destination_publique_seulement(v, ok):
    assert (rg.valider_destination(v) is not None) is ok


def test_masque_premier_octet_et_port():
    assert rg.masquer_destination("185.12.34.56:6667") == "185.x.x.x:6667"
    assert rg.masquer_destination("pas une adresse") is None and rg.masquer_destination(None) is None


# ------------------------------------------------------------------ lecture du réglage
def test_conf_livree_relais_inactif(tmp_path):
    p = tmp_path / "c.toml"
    p.write_text(BASE)
    e = rg.lire(p)
    assert e["actif"] is False and e["destination"] is None and e["valide"] is False
    assert rg.lire(tmp_path / "absent.toml")["actif"] is False


def test_lecture_masque_la_destination(tmp_path):
    p = tmp_path / "c.toml"
    p.write_text(f'[c2.relais_tor]\nactif = true\ndestination = "{PUBLIC}"\n')
    e = rg.lire(p)
    assert e["actif"] and e["valide"] and e["destination_masquee"] == "8.x.x.x:6667"
    assert e["duree_max"] == 120 and e["socks_local"] is True


def test_tor_en_lecture_seule(tmp_path):
    tcp = tmp_path / "tcp"
    tcp.write_text("  sl  local_address rem_address   st\n   0: 0100007F:2362 00000000:0000 0A 00000000\n")
    (tmp_path / "torrc.d").mkdir()
    assert rg.tor_etat(tcp, tmp_path / "torrc.d") == {"drop_in": False, "ecoute": True, "disponible": True}
    (tmp_path / "torrc.d" / rg.DROP_IN).write_text("SocksPort 127.0.0.1:9058\n")
    tcp.write_text("  sl  local_address rem_address   st\n   0: 0100007F:2362 00000000:0000 01 0\n")
    assert rg.tor_etat(tcp, tmp_path / "torrc.d") == {"drop_in": True, "ecoute": False, "disponible": False}
    assert rg.tor_etat(tmp_path / "absent", tmp_path / "x")["disponible"] is False


def test_suggestion_depuis_le_rapport():
    r = {"c2_groupes": [{"proto": "udp", "port": 53, "flux": 900, "exemples": ["8.8.8.8"]},
                        {"proto": "tcp", "port": 80, "flux": 5, "exemples": ["10.0.0.1", "1.1.1.1"]},
                        {"proto": "tcp", "port": 6667, "flux": 50, "exemples": ["203.0.113.9", "8.8.4.4"]}]}
    assert rg.suggerer(r) == "8.8.4.4:6667"           # le groupe TCP le plus actif, adresse publique seulement
    assert rg.suggerer({"c2_groupes": [{"proto": "tcp", "port": 80, "flux": 1, "exemples": ["8.8.4.4:8080"]}]}) == "8.8.4.4:8080"
    assert rg.suggerer({"c2_groupes": []}) is None and rg.suggerer(None) is None


# ------------------------------------------------------------------ édition du TOML
def test_modifier_texte_ajoute_la_section_sans_toucher_au_reste():
    n = rg.modifier_texte(BASE, True, PUBLIC)
    assert n.startswith(BASE.rstrip("\n")) and lire_c2_texte(n)["relais"]["destination"] == PUBLIC
    assert lire_c2_texte(rg.modifier_texte(n, False, None)).get("relais") is None


def test_modifier_texte_remplace_en_place_et_garde_les_bornes():
    t = '[c2]\nreponse = "echo"\n\n[c2.relais_tor]\nactif = false\ndestination = "8.8.8.8:1"\nduree_max = 30\n\n[autre]\nx = 1\n'
    n = rg.modifier_texte(t, True, PUBLIC)
    d = lire_c2_texte(n)
    assert d["reponse"] == "echo" and d["relais"]["duree_max"] == 30 and d["relais"]["destination"] == PUBLIC
    assert "[autre]\nx = 1" in n and n.count("actif") == 1


def test_modifier_texte_desactive_sans_effacer_la_destination():
    t = f'[c2.relais_tor]\nactif = true\ndestination = "{PUBLIC}"\n'
    n = rg.modifier_texte(t, False, None)
    assert f'destination = "{PUBLIC}"' in n and "actif = false" in n


def lire_c2_texte(texte, tmp=[0]):  # noqa: B006
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "c.toml"
        p.write_text(texte)
        return lire_c2(p)


# ------------------------------------------------------------------ application (ctl root, double tampon)
@pytest.fixture
def racine(tmp_path):
    r = tmp_path / "racine"
    (r / "etc/secubox").mkdir(parents=True)
    (r / "etc/tor/torrc.d").mkdir(parents=True)
    (r / "usr/share/secubox-sas-banc").mkdir(parents=True)
    (r / "usr/share/secubox-sas-banc/tor-sas-banc.conf").write_text("SocksPort 127.0.0.1:9058 IsolateDestAddr\n")
    (r / "run/secubox-sas-banc").mkdir(parents=True)
    (r / "etc/secubox/sas-banc.toml").write_text(BASE)
    (r / "etc/secubox/sas-banc.toml").chmod(0o640)
    return r


def _demande(r, **d):
    (r / "run/secubox-sas-banc/demande-relais").write_text(json.dumps(d))


def _appliquer(r, recharges=None):
    appels = [] if recharges is None else recharges
    res = rg.appliquer(rg.Chemins(r), recharger=lambda: appels.append(1) or True)
    return res, appels


def test_activation_double_tampon_audit_et_dropin(racine):
    _demande(racine, acteur="admin", actif=True, destination=PUBLIC)
    res, recharges = _appliquer(racine)
    conf = racine / "etc/secubox/sas-banc.toml"
    assert res["ok"] and res["raison"] == "active" and res["destination"] == "8.x.x.x:6667"
    assert lire_c2(conf)["relais"]["destination"] == PUBLIC
    assert (conf.parent / "sas-banc.toml.avant").read_text() == BASE           # copie de repli
    assert not (conf.parent / "sas-banc.toml.nouveau").exists()                 # fantôme nettoyé
    assert oct(conf.stat().st_mode & 0o777) == "0o640"
    assert (racine / "etc/tor/torrc.d" / rg.DROP_IN).is_file() and recharges == [1]
    assert not (racine / "run/secubox-sas-banc/demande-relais").exists()        # demande consommée
    audit = json.loads((racine / "var/log/secubox/audit.log").read_text().splitlines()[-1])
    assert audit["event"] == "banc_relais" and audit["raison"] == "active" and audit["acteur"] == "admin"
    assert PUBLIC.split(":")[0] not in json.dumps(audit)                         # jamais l'adresse en clair
    assert json.loads((racine / "run/secubox-sas-banc-reglage/resultat.json").read_text())["ok"] is True


def test_desactivation_ne_touche_pas_a_tor(racine):
    _demande(racine, acteur="admin", actif=True, destination=PUBLIC)
    _appliquer(racine)
    _demande(racine, acteur="admin", actif=False, destination=None)
    res, recharges = _appliquer(racine)
    assert res["ok"] and res["raison"] == "desactive" and recharges == []
    assert "relais" not in lire_c2(racine / "etc/secubox/sas-banc.toml")
    assert (racine / "etc/tor/torrc.d" / rg.DROP_IN).is_file()


def test_activation_reutilise_la_destination_deja_reglee(racine):
    (racine / "etc/secubox/sas-banc.toml").write_text(f'[c2.relais_tor]\nactif = false\ndestination = "{PUBLIC}"\n')
    _demande(racine, acteur="admin", actif=True, destination=None)
    assert _appliquer(racine)[0]["ok"]


@pytest.mark.parametrize("demande,raison", [
    ({"acteur": "admin", "actif": True, "destination": "10.0.0.1:80"}, "destination_invalide"),
    ({"acteur": "admin", "actif": True, "destination": None}, "destination_requise"),
    ({"acteur": "a;b", "actif": True, "destination": PUBLIC}, "acteur_invalide"),
    ({"acteur": "admin", "actif": "oui"}, "demande_invalide"),
    ({"acteur": "admin", "actif": True, "destination": PUBLIC, "socks": "10.0.0.1:1"}, "demande_invalide"),
])
def test_demandes_refusees_config_inchangee(racine, demande, raison):
    _demande(racine, **demande)
    res, recharges = _appliquer(racine)
    assert not res["ok"] and res["raison"] == raison and recharges == []
    assert (racine / "etc/secubox/sas-banc.toml").read_text() == BASE
    assert json.loads((racine / "var/log/secubox/audit.log").read_text().splitlines()[-1])["raison"] == "refus_" + raison
    assert not (racine / "run/secubox-sas-banc/demande-relais").exists()


def test_tor_absent_refus_et_rechargement_en_echec(racine):
    (racine / "etc/tor/torrc.d").rmdir()
    _demande(racine, acteur="admin", actif=True, destination=PUBLIC)
    assert _appliquer(racine)[0]["raison"] == "tor_absent"
    (racine / "etc/tor/torrc.d").mkdir()
    _demande(racine, acteur="admin", actif=True, destination=PUBLIC)
    res = rg.appliquer(rg.Chemins(racine), recharger=lambda: False)
    assert res["raison"] == "tor_rechargement" and not (racine / "etc/tor/torrc.d" / rg.DROP_IN).exists()
    assert (racine / "etc/secubox/sas-banc.toml").read_text() == BASE


def test_conf_invalide_retour_arriere(racine):
    conf = racine / "etc/secubox/sas-banc.toml"
    conf.write_text('pas = du toml [\n')   # TOML déjà invalide : le fantôme est refusé, rien n'est remplacé
    avant = conf.read_text()
    _demande(racine, acteur="admin", actif=True, destination=PUBLIC)
    res, _ = _appliquer(racine)
    assert not res["ok"] and res["raison"] == "toml_invalide" and conf.read_text() == avant
    assert not (conf.parent / "sas-banc.toml.nouveau").exists()


def test_demande_lien_symbolique_refusee(racine):
    cible = racine / "autre"
    cible.write_text(json.dumps({"acteur": "admin", "actif": True, "destination": PUBLIC}))
    os.symlink(cible, racine / "run/secubox-sas-banc/demande-relais")
    res, _ = _appliquer(racine)
    assert not res["ok"] and (racine / "etc/secubox/sas-banc.toml").read_text() == BASE


# ------------------------------------------------------------------ ctl : verbe, unités, droits
def test_ctl_verbe_relais_appliquer_essai(racine):
    ctl = PKG / "sbin/secubox-sas-bancctl"
    if os.geteuid() == 0:
        pytest.skip("mode essai refusé sous root")
    _demande(racine, acteur="admin", actif=True, destination=PUBLIC)
    env = dict(os.environ, SECUBOX_SAS_BANC_ESSAI=str(racine), SBX_SAS_BANC_LIB=str(PKG))
    p = subprocess.run([str(ctl), "relais-appliquer"], capture_output=True, text=True, env=env)
    assert p.returncode == 0, p.stderr
    assert json.loads(p.stdout) == {"ok": True, "raison": "active"}
    assert "relais" in lire_c2(racine / "etc/secubox/sas-banc.toml")
    p = subprocess.run([str(ctl), "relais-appliquer", "x"], capture_output=True, text=True, env=env)
    assert p.returncode == 2


def test_paquet_unites_apparmor_postinst():
    rules = (PKG / "debian/rules").read_text()
    for f in ("secubox-sas-banc-relais.service", "secubox-sas-banc-relais.path"):
        assert f"systemd/{f}" in rules and (PKG / "systemd" / f).is_file()
    chemin = (PKG / "systemd/secubox-sas-banc-relais.path").read_text()
    assert "PathExists=/run/secubox-sas-banc/demande-relais" in chemin
    svc = (PKG / "systemd/secubox-sas-banc-relais.service").read_text()
    assert "ExecStart=/usr/sbin/secubox-sas-bancctl relais-appliquer" in svc and "Type=oneshot" in svc
    assert "NoNewPrivileges=yes" in svc and "IPAddressDeny=any" in svc and "ProtectSystem=strict" in svc
    assert "secubox-sas-banc-relais.path" in (PKG / "debian/postinst").read_text()
    aa = (PKG / "apparmor/secubox-sas-banc-api").read_text()
    for chemin_aa in ("/etc/secubox/sas-banc.toml r,", "/run/secubox-sas-banc/demande-relais rw,",
                      "/run/secubox-sas-banc-reglage/resultat.json r,", "/proc/net/tcp r,"):
        assert chemin_aa in aa, chemin_aa
    # le ctl reste hors sudoers : le verbe n'est lancé que par l'unité root, jamais par l'API
    assert "relais-appliquer" not in (PKG / "debian/secubox-sas-banc.sudoers").read_text()
    ctl = (PKG / "sbin/secubox-sas-bancctl").read_text()
    assert "relais-appliquer)" in ctl and "sas_banc.reglage" in ctl


# ------------------------------------------------------------------ API
@pytest.fixture
def api(tmp_path, monkeypatch):
    run = tmp_path / "run"
    reg = tmp_path / "reglage"
    run.mkdir()
    reg.mkdir()
    conf = tmp_path / "sas-banc.toml"
    conf.write_text(BASE)
    p = tmp_path / "passages" / ID
    p.mkdir(parents=True)
    (p / "rapport.json").write_text(json.dumps({"id": ID, "sha256": "e" * 64, "c2_groupes": [
        {"proto": "tcp", "port": 6667, "flux": 9, "exemples": ["8.8.4.4"]}]}))
    tcp = tmp_path / "tcp"
    tcp.write_text("  sl\n")
    monkeypatch.setattr(main, "PASSAGES", tmp_path / "passages")
    monkeypatch.setattr(main, "RUN", run)
    monkeypatch.setattr(main, "CONF", conf)
    monkeypatch.setattr(main, "RESULTAT_RELAIS", reg / "resultat.json")
    monkeypatch.setattr(main, "PROC_TCP", tcp)
    monkeypatch.setattr(main, "TORRC_D", tmp_path / "torrc.d")
    main.app.dependency_overrides[require_lecture] = lambda: {"sub": "lecteur"}
    main.app.dependency_overrides[require_jwt] = lambda: {"sub": "admin"}
    yield TestClient(main.app), tmp_path
    main.app.dependency_overrides.clear()


G = {"X-SBX-Geste": "1"}


def test_api_gardes_relais():
    gardes = [(r.methods, [d.call for d in r.dependant.dependencies]) for r in main.app.routes
              if getattr(r, "path", "") == "/relais"]
    par = {tuple(sorted(m)): c for m, c in gardes}
    assert require_lecture in par[("GET",)] and require_jwt in par[("POST",)]


def test_api_lecture_etat(api):
    c, tmp = api
    j = c.get("/relais").json()
    assert j["actif"] is False and j["destination_masquee"] is None and j["demande_en_attente"] is False
    assert j["tor"] == {"drop_in": False, "ecoute": False, "disponible": False} and j["dernier"] is None
    (tmp / "reglage" / "resultat.json").write_text(json.dumps({"t": "x", "ok": True, "raison": "active", "acteur": "a",
                                                               "actif": True, "destination": "8.x.x.x:6667"}))
    assert c.get("/relais").json()["dernier"]["raison"] == "active"


def test_api_lecture_jamais_adresse_en_clair(api):
    c, tmp = api
    (tmp / "sas-banc.toml").write_text(f'[c2.relais_tor]\nactif = true\ndestination = "{PUBLIC}"\n')
    corps = c.get("/relais").text
    assert "8.8.4.4" not in corps and "8.x.x.x:6667" in corps


def test_api_suggestion_masquee_depuis_un_passage(api):
    c, _ = api
    j = c.get(f"/relais?passage={ID}").json()
    assert j["suggestion"] == {"disponible": True, "destination_masquee": "8.x.x.x:6667"}
    assert "8.8.4.4" not in c.get(f"/relais?passage={ID}").text
    assert c.get("/relais?passage=../x").status_code == 400
    assert c.get("/relais?passage=20261208120000-ffffffff").json()["suggestion"] == {"disponible": False,
                                                                                    "destination_masquee": None}


def test_api_ecriture_exige_geste_et_depose_une_demande(api):
    c, tmp = api
    assert c.post("/relais", json={"actif": True, "destination": PUBLIC}).status_code == 400
    assert not (tmp / "run" / "demande-relais").exists()
    r = c.post("/relais", json={"actif": True, "destination": PUBLIC}, headers=G)
    assert r.status_code == 200 and r.json() == {"etat": "demande"} and PUBLIC not in r.text
    assert json.loads((tmp / "run" / "demande-relais").read_text()) == {"acteur": "admin", "actif": True,
                                                                        "destination": PUBLIC}
    assert c.get("/relais").json()["demande_en_attente"] is True
    # la config de l'API n'a PAS changé : seule la demande est déposée, le ctl root applique
    assert (tmp / "sas-banc.toml").read_text() == BASE


def test_api_depuis_passage_resout_la_destination_cote_serveur(api):
    c, tmp = api
    r = c.post("/relais", json={"actif": True, "depuis_passage": ID}, headers=G)
    assert r.status_code == 200 and "8.8.4.4" not in r.text
    assert json.loads((tmp / "run" / "demande-relais").read_text())["destination"] == PUBLIC


@pytest.mark.parametrize("corps,code", [
    ({"actif": True}, 400),                                          # aucune destination connue
    ({"actif": True, "destination": "10.0.0.1:80"}, 400),
    ({"actif": True, "destination": "pas une adresse"}, 400),
    ({"actif": True, "depuis_passage": "../../etc"}, 400),
    ({"actif": True, "depuis_passage": "20261208120000-ffffffff"}, 404),
    ({"actif": "oui"}, 422),
    ({"actif": True, "destination": PUBLIC, "socks": "10.0.0.1:9"}, 422),
])
def test_api_ecriture_refus(api, corps, code):
    c, tmp = api
    assert c.post("/relais", json=corps, headers=G).status_code == code
    assert not (tmp / "run" / "demande-relais").exists()


def test_api_desactivation_sans_destination(api):
    c, tmp = api
    assert c.post("/relais", json={"actif": False}, headers=G).json() == {"etat": "demande"}
    assert json.loads((tmp / "run" / "demande-relais").read_text()) == {"acteur": "admin", "actif": False,
                                                                        "destination": None}


def test_api_ecriture_sans_jeton_refusee():
    main.app.dependency_overrides.clear()
    assert TestClient(main.app).post("/relais", json={"actif": False}, headers=G).status_code == 401


# ------------------------------------------------------------------ page
PAGE = (PKG / "www/sas-banc/index.html").read_text(encoding="utf-8")


def test_page_bouton_relais_et_rejeu():
    for ident in ('id="bRelais"', 'id="relais"', 'id="rActif"', 'id="rEtat"', 'id="rTor"', 'id="bRejouer"'):
        assert ident in PAGE, ident
    assert "API+'relais'" in PAGE and "API+'rejouer'" in PAGE and "mettre-en-file" not in PAGE
    # la page n'affiche ni ne manipule jamais l'adresse du C2 : le serveur la résout depuis le passage
    assert "depuis_passage" in PAGE
    assert PAGE.count("method:'POST'") == 2 and PAGE.count("'X-SBX-Geste'") >= 1
    assert "innerHTML" not in PAGE and "confirm(" not in PAGE


def test_page_rejeu_seulement_echantillon_avec_empreinte():
    assert "p.type==='echantillon'" in PAGE and "sha256" in PAGE


# ------------------------------------------------------------------ dialogue avec le C2 (0.15.0)
def _rapport_avec_dialogue(tmp, n=60):
    d = tmp / "passages" / ID
    r = json.loads((d / "rapport.json").read_text())
    r["c2_conversations"] = [{"fichier": f"c2/{i:03d}-<ip>_49152.echange.json", "dest": "<ip>", "port": 49152,
                              "mode": "simulateur", "reponse": "rien", "relais": None, "debut": "2026-12-10T08:48:18Z",
                              "duree_ms": 10994, "recus": 918, "envoyes": 0, "segments": 1,
                              "lignes": [f"+0.139s robot → 918 o : POST /soap.cgi HTTP/1.1 ⏎ Host: 198.51.100.7:49152 {j}"
                                         for j in range(45)]} for i in range(n)]
    (d / "rapport.json").write_text(json.dumps(r))


def test_analyse_expose_le_dialogue_borne_et_masque(api):
    c, tmp = api
    _rapport_avec_dialogue(tmp)
    j = c.get(f"/passages/{ID}/analyse").json()
    conv = j["c2_conversations"]
    assert len(conv) == 50 and all(len(x["lignes"]) == 40 for x in conv)          # 50 conversations, 40 lignes
    assert conv[0]["mode"] == "simulateur" and conv[0]["port"] == 49152 and conv[0]["recus"] == 918
    assert conv[0]["lignes"][0].startswith("+0.139s robot → 918 o : POST /soap.cgi")
    assert "198.51.100.7" not in json.dumps(j) and "Host: <ip>:49152" in conv[0]["lignes"][0]  # masqué en profondeur


def test_direct_porte_les_dialogues_du_passage_en_cours(api):
    c, tmp = api
    d = tmp / "passages" / ID
    (d / "c2").mkdir()
    (tmp / "run" / "passage").write_text(ID + "\n")
    (d / "c2" / "001-203.0.113.9_6667.echange.json").write_text(json.dumps({
        "format": "secubox-sas-banc/c2-echange/1", "mode": "simulateur", "reponse": "rien", "duree_ms": 50, "recus": 5,
        "envoyes": 0, "segments": [{"sens": "recu", "t_ms": 10, "octets": 5, "donnees": "SEVMTE8="}]}))
    conv = c.get(f"/passages/{ID}/direct").json()["c2_conversations"]
    assert len(conv) == 1 and "robot → 5 o : HELLO" in conv[0]["lignes"][0] and "203.0.113.9" not in json.dumps(conv)
    (tmp / "run" / "passage").unlink()
    assert c.get(f"/passages/{ID}/direct").json()["c2_conversations"] == []        # passage fini : rapport.json fait foi


def test_page_dialogue_c2():
    for m in ('id="pDialogue"', 'id="dialogue"', "c2_conversations", "⬆️", "⬇️", "split(' ⏎ ')", "ETAT.conv"):
        assert m in PAGE, m
    assert "innerHTML" not in PAGE
