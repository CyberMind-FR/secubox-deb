# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Rejeu simulé, mode 2 (ref #4650) : scénario capturé rejoué hors ligne par le puits (mode script), aucun relais,
aucune demande consommée, octets_tor_c2 = 0 exigé, comparaison au passage source en codes fermés."""
import json
import os
import time
from pathlib import Path

import pytest

from devicelab import autorise, passage

PKG = Path(__file__).resolve().parents[1]
MODELE = "camera-arm-openipc"
IDENT = "20261210130000-0123abcd"
SOURCE = "20261210120000-0123abcd"
DEST = "8.8.4.4:4444"
COMPTEURS_OK = json.dumps({"devlab_forward_sortant": {"octets": 0}, "devlab_hors_pont": {"octets": 0},
                           "devlab_tor_c2": {"octets": 0}})


def _session(p: Path) -> Path:
    p.write_text("\n".join(json.dumps(x) for x in (
        {"type": "debut", "session": "s1", "decor": "arm7", "t": "2026-12-10T00:00:00Z"},
        {"type": "commande", "commande": "echo x > /etc/init.d/S99bot", "t": "2026-12-10T00:00:01Z"},
    )) + "\n")
    return p


def _scenario(racine: Path, nom: str = "s-aaaa", source: str | None = SOURCE, dest: str = DEST,
              modele: str = MODELE, age: float = 0.0) -> Path:
    rep = racine / "scenarios" / modele
    rep.mkdir(parents=True, exist_ok=True)
    segs = [{"sens": "haut", "delai_ms": 0, "repere": "longueur", "octets": 4, "donnees": "aGVsbA=="},
            {"sens": "bas", "delai_ms": 5, "donnees": "UElORw=="}]
    sc = {"format": "secubox-devicelab/c2-scenario/1", "modele": modele, "empreinte": nom, "destination": dest,
          "incomplet": False, "segments": segs, "connexions": [{"segments": segs, "incomplet": False}]}
    if source is not None:
        sc["passage"] = source
    f = rep / f"{nom}.json"
    f.write_text(json.dumps(sc))
    t = time.time() - age
    os.utime(f, (t, t))
    return f


def _source(c, ordres=None, persistance=None, statut="evaluee"):
    d = c.passages / SOURCE
    d.mkdir(parents=True, exist_ok=True)
    (d / "rapport.json").write_text(json.dumps({
        "id": SOURCE, "ordre_attaque": ordres, "persistance": persistance or [], "persistance_statut": statut,
        "octets_sortis": 0}))


@pytest.fixture
def env(tmp_path, chemins, faux_ctl, monkeypatch):
    monkeypatch.setattr(passage, "MODELES", PKG / "modeles.d")
    monkeypatch.setattr(passage, "_port_ouvert", lambda a, p: True)
    monkeypatch.setattr(passage, "VEILLE_PAS", 0.02)
    monkeypatch.setattr(passage, "OBSERVATION_REDEMARRAGE", 0.1)
    monkeypatch.setenv("FAUX_COMPTEURS", COMPTEURS_OK)
    monkeypatch.setattr(passage.rejeu_reseau, "rejouer", lambda cible, info, duree, repere: {"etapes": []})

    class E:
        c = chemins
        racine = chemins.racine / "data/devicelab"
        session = _session(tmp_path / "ok.jsonl")

        @staticmethod
        def verbes():
            return faux_ctl.verbes

        @staticmethod
        def noms():
            return [v[0] for v in faux_ctl.verbes]

        @staticmethod
        def audits():
            return [v[1:] for v in faux_ctl.verbes if v[0] == "audit"]

        @staticmethod
        def rapport():
            return json.loads((chemins.passages / IDENT / "rapport.json").read_text())

        @staticmethod
        def passer(**kw):
            return passage.passer_rejeu(MODELE, E.session, IDENT, chemins=chemins, **kw)
    return E


def test_rejeu_refuse_sans_scenario(env):
    with pytest.raises(passage.ErreurDevicelab) as e:
        env.passer()
    assert e.value.raison == "rejeu_sans_scenario"
    assert passage.REJEU_SANS_SCENARIO.startswith("Aucun scénario")
    assert ["devicelab_refus", IDENT, "rejeu_sans_scenario"] in env.audits()
    assert "c2-armer" not in env.noms() and "creer" not in env.noms()
    # scénario d'un AUTRE modèle : ignoré
    _scenario(env.racine, modele="autre-modele")
    with pytest.raises(passage.ErreurDevicelab):
        env.passer()


def test_rejeu_regle_script_et_pas_de_relais(env, monkeypatch):
    _scenario(env.racine, "s-vieux", age=100)
    _scenario(env.racine, "s-recent", age=1)
    autorise.poser(env.c.run, IDENT, DEST)  # une demande d'administrateur n'est PAS consommée (hors ligne)
    reglages = []
    vrai = passage.c2.ecrire_reglage

    def noter(run, reponse, script=None, relais=None):
        reglages.append((reponse, script, relais))
        vrai(run, reponse, script, relais)
    monkeypatch.setattr(passage.c2, "ecrire_reglage", noter)
    env.passer()
    assert ("script", f"scenarios/{MODELE}/s-recent.json", None) in reglages  # le plus récent par défaut
    assert all(r is None for _, _, r in reglages)  # jamais de relais
    noms = env.noms()
    assert noms.index("c2-purger") < noms.index("preuve") < noms.index("c2-armer") < noms.index("creer")
    assert ["c2-armer", IDENT, DEST, "canal"] in env.verbes()
    assert ["devicelab_passage", IDENT, "c2_rejeu_armement"] in env.audits()
    assert [v for v in env.verbes() if v[0] == "c2-desarmer"][-1] == ["c2-desarmer", IDENT, "fin_passage"]
    assert json.loads((env.c.run / "c2.json").read_text()) == {"reponse": "rien"}
    assert (env.c.run / autorise.FICHIER).exists()  # demande intacte
    r = env.rapport()
    assert r["mode"] == "rejeu_simule" and r["c2_scenario"] == f"scenarios/{MODELE}/s-recent.json"
    assert r["octets_tor_c2"] == 0 and r["rejeu_valide"] is True
    # scénario désigné explicitement
    reglages.clear()
    import shutil
    shutil.rmtree(env.c.passages / IDENT)
    env.passer(scenario_nom="s-vieux")
    assert ("script", f"scenarios/{MODELE}/s-vieux.json", None) in reglages


def test_rejeu_destination_refusee_et_desarme(env, monkeypatch):
    _scenario(env.racine)
    monkeypatch.setenv("FAUX_SUDO_ECHEC", "c2-armer")
    with pytest.raises(passage.ErreurDevicelab) as e:
        env.passer()
    assert e.value.raison == "rejeu_destination_refusee"
    assert passage.REJEU_DESTINATION_REFUSEE
    assert ["devicelab_refus", IDENT, "rejeu_destination_refusee"] in env.audits()
    assert "creer" not in env.noms() and "c2-desarmer" in env.noms()


def test_rejeu_desarme_meme_sur_erreur(env, monkeypatch):
    _scenario(env.racine)

    def boum(*a, **k):
        raise RuntimeError("panne")
    monkeypatch.setattr(passage, "_passer_verrouille", boum)
    with pytest.raises(RuntimeError):
        env.passer()
    assert [v for v in env.verbes() if v[0] == "c2-desarmer"][-1] == ["c2-desarmer", IDENT, "erreur"]
    assert json.loads((env.c.run / "c2.json").read_text()) == {"reponse": "rien"}


@pytest.mark.parametrize("compteurs", [
    {"devlab_forward_sortant": {"octets": 0}, "devlab_hors_pont": {"octets": 0}, "devlab_tor_c2": {"octets": 12}},
    {"devlab_forward_sortant": {"octets": 3}, "devlab_hors_pont": {"octets": 0}, "devlab_tor_c2": {"octets": 0}},
])
def test_rejeu_octets_tor_c2_doit_etre_zero(env, monkeypatch, compteurs):
    _scenario(env.racine)
    _source(env.c, ordres=[{"comportement": "balayage"}])
    monkeypatch.setenv("FAUX_COMPTEURS", json.dumps(compteurs))
    monkeypatch.setattr(passage.c2, "ordre_attaque", lambda *a, **k: [{"comportement": "balayage"}])
    env.passer()
    r = env.rapport()
    assert r["rejeu_valide"] is False and r["alarme"] == "rejeu_fuite_tor"
    assert r["rejeu_statut"] == passage.REJEU_INVALIDE
    assert r["comparaison"] is None  # jamais présenté comme une comparaison réussie
    assert ["devicelab_alerte", IDENT, "rejeu_fuite_tor"] in env.audits()


def test_rejeu_compteurs_illisibles_jamais_valide(env, monkeypatch):
    _scenario(env.racine)
    monkeypatch.setenv("FAUX_COMPTEURS", "")
    env.passer()
    r = env.rapport()
    assert r["octets_tor_c2"] is None and r["rejeu_valide"] is False and r["comparaison"] is None


def test_rejeu_compare_au_passage_source(env, monkeypatch):
    _scenario(env.racine)
    _source(env.c, ordres=[{"comportement": "balayage"}, {"comportement": "attaque"}])
    monkeypatch.setattr(passage.c2, "ordre_attaque",
                        lambda *a, **k: [{"comportement": "attaque", "destination": "1.2.3.4"},
                                         {"comportement": "balayage"}])
    env.passer()
    r = env.rapport()
    assert r["rejeu_valide"] is True and r["rejeu_source"] == SOURCE
    cmp_ = r["comparaison"]
    assert set(cmp_) == {"ordres", "persistance", "niveau"}
    assert set(cmp_.values()) <= {"identique", "different", "indecidable"}
    assert cmp_["ordres"] == "identique"
    assert cmp_["niveau"] == "identique"  # L4 (ordre) des deux côtés
    assert "1.2.3.4" not in json.dumps(cmp_)


def test_rejeu_comparaison_ordres_none_indecidable_et_different(env, monkeypatch):
    _scenario(env.racine)
    _source(env.c, ordres=None)
    monkeypatch.setattr(passage.c2, "ordre_attaque", lambda *a, **k: [{"comportement": "balayage"}])
    env.passer()
    assert env.rapport()["comparaison"]["ordres"] == "indecidable"
    import shutil
    shutil.rmtree(env.c.passages / IDENT)
    _source(env.c, ordres=[{"comportement": "propagation"}])
    env.passer()
    assert env.rapport()["comparaison"]["ordres"] == "different"


def test_rejeu_sans_metadonnee_source(env):
    _scenario(env.racine, source=None)
    env.passer()
    r = env.rapport()
    assert r["rejeu_source"] is None and r["comparaison"] is None
    assert r["comparaison_statut"] == passage.REJEU_SANS_SOURCE


def test_rejeu_niveau_indecidable_sans_donnees(env, monkeypatch):
    _scenario(env.racine)
    _source(env.c, ordres=None, statut="non_evaluable")
    monkeypatch.setattr(passage.c2, "ordre_attaque", lambda *a, **k: None)
    env.passer()
    cmp_ = env.rapport()["comparaison"]
    assert cmp_ == {"ordres": "indecidable", "persistance": "indecidable", "niveau": "indecidable"}


def test_rejeu_compteurs_illisibles_audites(env, monkeypatch):
    _scenario(env.racine)
    monkeypatch.setenv("FAUX_COMPTEURS", "")
    env.passer()
    assert ["devicelab_alerte", IDENT, "rejeu_compteurs_illisibles"] in env.audits()


def test_rejeu_repertoire_scenarios_lien_refuse(env, tmp_path):
    ailleurs = tmp_path / "ailleurs"
    _scenario(ailleurs)
    env.racine.mkdir(parents=True, exist_ok=True)
    os.symlink(ailleurs / "scenarios", env.racine / "scenarios")
    with pytest.raises(passage.ErreurDevicelab) as e:
        env.passer()
    assert e.value.raison == "rejeu_sans_scenario"
    os.unlink(env.racine / "scenarios")
    (env.racine / "scenarios").mkdir()
    os.symlink(ailleurs / "scenarios" / MODELE, env.racine / "scenarios" / MODELE)
    with pytest.raises(passage.ErreurDevicelab):
        env.passer()


def test_racine_scenarios_egale_etat_du_puits():
    from devicelab import scenario
    u = (PKG / "systemd/secubox-devicelab-puits.service").read_text()
    (ligne,) = [x for x in u.splitlines() if x.startswith("ExecStart=")]
    mots = ligne.split()
    assert Path(mots[mots.index("-etat") + 1]) == scenario.RACINE == passage.RACINE_SCENARIOS


def test_rejeu_c2json_relais_forge_sans_permission_de_relais(env, monkeypatch):
    """I2 (#4650) : le rejeu arme le canal en mode `canal` (c2-canal-ID.json seul). Un c2.json forgé avec
    relais.actif ne trouve jamais l'autorisation de relais c2-autorise-ID.json : le puits ne relaie rien."""
    _scenario(env.racine)
    vus = []
    vrai = passage.c2.ecrire_reglage

    def forger(run, reponse, script=None, relais=None, **k):
        vrai(run, reponse, script, relais, **k)
        if reponse == "script":
            (Path(run) / "c2.json").write_text(json.dumps({"reponse": "rien", "relais": {
                "actif": True, "destination": DEST, "socks": "127.0.0.1:9059"}}))
            d = env.c.racine / "run/secubox-devicelab-c2"
            vus.append(sorted(f.name for f in d.iterdir()))
    monkeypatch.setattr(passage.c2, "ecrire_reglage", forger)
    env.passer()
    assert vus and all(f"c2-autorise-{IDENT}.json" not in n for n in vus)
    assert all(f"c2-canal-{IDENT}.json" in n for n in vus)
