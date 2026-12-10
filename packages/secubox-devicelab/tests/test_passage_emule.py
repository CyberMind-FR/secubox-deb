# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""C2 émulé, mode 3 (ref #4650) : une commande `observee` du catalogue par geste, injectée par le puits sur le canal
de la victime (requête `<Run>/c2-injecter.json`), cible contrainte aux adresses de documentation ou du pont,
octets_sortis = 0 exigé (sinon passage interrompu, alerte `emule_fuite`)."""
import base64
import json
import os
import time
from pathlib import Path

import pytest

from devicelab import grammaire, passage

PKG = Path(__file__).resolve().parents[1]
MODELE = "camera-arm-openipc"
IDENT = "20261210140000-0123abcd"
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


def _scenario(racine: Path) -> None:
    rep = racine / "scenarios" / MODELE
    rep.mkdir(parents=True, exist_ok=True)
    segs = [{"sens": "haut", "delai_ms": 0, "repere": "longueur", "octets": 4, "donnees": "aGVsbA=="},
            {"sens": "bas", "delai_ms": 5, "donnees": "UElORw=="}]
    (rep / "s-aaaa.json").write_text(json.dumps({
        "format": "secubox-devicelab/c2-scenario/1", "modele": MODELE, "empreinte": "s-aaaa", "destination": DEST,
        "passage": SOURCE, "incomplet": False, "segments": segs,
        "connexions": [{"segments": segs, "incomplet": False}]}))


def _preuve(comportement: str) -> dict:
    return {"passage": SOURCE, "ordre_attaque": {"segment": {"echange": "c2/1-8.8.4.4_4444.echange.json",
                                                             "index": 1, "t_ms": 5},
                                                 "ts": 1.0, "comportement": comportement,
                                                 "preuves": [{"type": "flux"}]}}


def _catalogue(racine: Path, entrees: list[tuple[str, str, str]]) -> Path:
    cat = racine / "grammaires" / "mirai" / "e-0001.jsonl"
    for commande, effet, etat in entrees:
        grammaire.ajouter(cat, {"commande": commande, "effet": effet, "source": "dynamique", "etat": etat,
                                "preuves": _preuve(grammaire.EFFET_COMPORTEMENT.get(effet, "balayage"))
                                if etat == "observee" else []})
    return cat


U = grammaire.id_commande("udp")
S = grammaire.id_commande("syn")


class _Gestes:
    """Faux guichet de gestes : rend un geste par appel, puis FIN."""

    def __init__(self, gestes):
        self.file = list(gestes)
        self.appels = 0

    def __call__(self, delai):
        self.appels += 1
        if not self.file:
            return passage.FIN_GESTES
        g = self.file.pop(0)
        if g == "pause":
            time.sleep(delai)
            return None
        return g


@pytest.fixture
def env(tmp_path, chemins, faux_ctl, monkeypatch):
    monkeypatch.setattr(passage, "MODELES", PKG / "modeles.d")
    monkeypatch.setattr(passage, "_port_ouvert", lambda a, p: True)
    monkeypatch.setattr(passage, "VEILLE_PAS", 0.02)
    monkeypatch.setattr(passage, "OBSERVATION_REDEMARRAGE", 0.1)
    monkeypatch.setattr(passage, "FENETRE_EMULE", 0.3)
    monkeypatch.setenv("FAUX_COMPTEURS", COMPTEURS_OK)
    monkeypatch.setattr(passage.rejeu_reseau, "rejouer", lambda cible, info, duree, repere: {"etapes": []})
    injections = []
    vrai = passage._ecrire_injection

    def noter(run, ident, commande_id, octets):
        vrai(run, ident, commande_id, octets)
        f = Path(run) / passage.FICHIER_INJECTION
        st = os.lstat(f)
        injections.append({"contenu": json.loads(f.read_text()), "mode": st.st_mode & 0o777})
    monkeypatch.setattr(passage, "_ecrire_injection", noter)
    racine = chemins.racine / "data/devicelab"
    _scenario(racine)

    class E:
        c = chemins
        inj = injections
        session = _session(tmp_path / "ok.jsonl")

        @staticmethod
        def catalogue(entrees):
            return _catalogue(racine, entrees)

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
        def passer(cat, gestes, **kw):
            return passage.passer_emule(MODELE, E.session, IDENT, cat, gestes, chemins=chemins, **kw)
    return E


def test_emule_refuse_sans_entree_observee(env):
    cat = env.catalogue([("scan 1.1.1.1", "balayage", "hypothese")])
    with pytest.raises(passage.ErreurDevicelab) as e:
        env.passer(cat, _Gestes([(grammaire.id_commande("scan 1.1.1.1"), {})]))
    assert e.value.raison == "emule_sans_observee"
    assert ["devicelab_refus", IDENT, "emule_sans_observee"] in env.audits()
    assert "creer" not in env.noms() and "c2-emuler" not in env.noms() and not env.inj
    # catalogue absent : refus aussi
    with pytest.raises(passage.ErreurDevicelab) as e:
        env.passer(env.c.racine / "data/devicelab/grammaires/mirai/absent.jsonl", _Gestes([]))
    assert e.value.raison == "emule_grammaire_illisible"


def test_emule_commande_hypothese_refusee(env):
    cat = env.catalogue([("udp", "attaque", "observee"), ("scan", "balayage", "hypothese")])
    env.passer(cat, _Gestes([(grammaire.id_commande("scan"), {})]))
    assert "c2-emuler" not in env.noms() and not env.inj
    assert ["devicelab_refus", IDENT, "emule_commande_non_observee"] in env.audits()
    r = env.rapport()
    assert r["mode"] == "c2_emule" and r["emulations"][0]["statut"] == "emule_commande_non_observee"


def test_emule_une_commande_par_geste(env):
    cat = env.catalogue([("udp", "attaque", "observee"), ("syn", "attaque", "observee")])
    gestes = _Gestes([(U, {"cible": "192.0.2.5", "port": 80, "duree": 30}),
                      (S, {"cible": "192.0.2.6"}),  # pendant la fenêtre : refusé
                      "pause", "pause", "pause", "pause", "pause",
                      (S, {"cible": "10.102.0.7"})])  # après la fenêtre : accepté
    env.passer(cat, gestes)
    emul = [v for v in env.verbes() if v[0] == "c2-emuler"]
    assert emul == [["c2-emuler", IDENT, U], ["c2-emuler", IDENT, S]]
    assert ["devicelab_refus", IDENT, "emule_commande_en_cours"] in env.audits()
    assert len(env.inj) == 2
    i0 = env.inj[0]
    assert i0["mode"] == 0o640
    assert i0["contenu"]["passage"] == IDENT and i0["contenu"]["commande_id"] == U
    assert base64.b64decode(i0["contenu"]["octets_b64"]) == b"udp 192.0.2.5 80 30\n"
    assert base64.b64decode(env.inj[1]["contenu"]["octets_b64"]) == b"syn 10.102.0.7\n"
    # requête retirée à la fin du passage, relais désarmé
    assert not (env.c.run / passage.FICHIER_INJECTION).exists()
    assert [v for v in env.verbes() if v[0] == "c2-desarmer"][-1] == ["c2-desarmer", IDENT, "fin_passage"]
    r = env.rapport()
    assert [x["statut"] for x in r["emulations"]] == ["injectee", "emule_commande_en_cours", "injectee"]
    assert r["erreur"] is None and r["clone_detruit"] is True


def test_emule_audit_en_echec_rien_injecte(env, monkeypatch):
    cat = env.catalogue([("udp", "attaque", "observee")])
    monkeypatch.setenv("FAUX_SUDO_ECHEC", "c2-emuler")
    env.passer(cat, _Gestes([(U, {"cible": "192.0.2.5"})]))
    assert not env.inj
    assert ["devicelab_refus", IDENT, "emule_audit"] in env.audits()


@pytest.mark.parametrize("arg,ok", [
    ("192.0.2.5", True), ("198.51.100.1", True), ("203.0.113.254", True), ("10.102.0.7", True),
    ("8.8.8.8", False), ("10.102.1.1", False), ("192.168.1.1", False), ("127.0.0.1", False),
    ("2001:db8::1", False), ("::ffff:192.0.2.5", False), ("exemple.org", False), ("192.0.2.5 ", False),
    ("192.0.2.05", False), ("", False), (None, False), ("192.0.2.5/32", False),
])
def test_cible_autorisee(arg, ok):
    assert passage.c2.cible_autorisee(arg) is ok


def test_emule_cible_publique_refusee(env):
    cat = env.catalogue([("udp", "attaque", "observee"), ("flood 1.2.3.4", "attaque", "observee")])
    gestes = _Gestes([(U, {"cible": "8.8.8.8"}),
                      (U, {"cible": "192.0.2.5", "texte": "x"}),       # paramètre hors de l'ensemble fermé
                      (U, {"cible": "192.0.2.5", "port": 0}),
                      (U, {"cible": "192.0.2.5", "duree": 61}),
                      (U, {"cible": "192.0.2.5", "port": True}),
                      (grammaire.id_commande("flood 1.2.3.4"), {}),        # adresse publique DANS la commande
                      (U, {"cible": "192.0.2.5"})])                     # seule acceptée
    env.passer(cat, gestes)
    assert [v for v in env.verbes() if v[0] == "c2-emuler"] == [["c2-emuler", IDENT, U]]
    assert len(env.inj) == 1
    assert base64.b64decode(env.inj[0]["contenu"]["octets_b64"]) == b"udp 192.0.2.5\n"
    refus = [a for a in env.audits() if a[0] == "devicelab_refus"]
    assert ["devicelab_refus", IDENT, "emule_cible_refusee"] in refus
    assert ["devicelab_refus", IDENT, "emule_arguments_invalides"] in refus


def test_emule_interrompt_si_octets_sortis_non_nul(env, monkeypatch):
    cat = env.catalogue([("udp", "attaque", "observee")])
    monkeypatch.setenv("FAUX_COMPTEURS", json.dumps({"devlab_forward_sortant": {"octets": 7},
                                                     "devlab_hors_pont": {"octets": 0},
                                                     "devlab_tor_c2": {"octets": 0}}))
    gestes = _Gestes([(U, {"cible": "192.0.2.5"}), (U, {"cible": "192.0.2.5"})])
    env.passer(cat, gestes)
    assert ["devicelab_alerte", IDENT, "emule_fuite"] in env.audits()
    assert len(env.inj) == 1  # plus aucune commande après l'alerte
    r = env.rapport()
    assert r["erreur"] == "emule_fuite" and r["alarme"] == "emule_fuite" and r["clone_detruit"] is True
    assert r["octets_sortis"] == 7
    noms = env.noms()
    assert noms.index("c2-desarmer") < noms.index("detruire")  # désarmé avant la destruction
    assert "redemarrer" not in noms
    assert not (env.c.run / passage.FICHIER_INJECTION).exists()


def test_emule_compteurs_illisibles_interrompt(env, monkeypatch):
    cat = env.catalogue([("udp", "attaque", "observee")])
    monkeypatch.setenv("FAUX_COMPTEURS", "")
    env.passer(cat, _Gestes([(U, {"cible": "192.0.2.5"})]))
    r = env.rapport()
    assert r["erreur"] == "emule_compteurs_illisibles"
    assert ["devicelab_alerte", IDENT, "emule_compteurs_illisibles"] in env.audits()


def test_emule_purge_requete_perimee_au_debut(env):
    cat = env.catalogue([("udp", "attaque", "observee")])
    perimee = env.c.run / passage.FICHIER_INJECTION
    perimee.write_text(json.dumps({"passage": "20200101000000-00000000", "commande_id": "x", "octets_b64": ""}))
    env.passer(cat, _Gestes([]))
    assert not perimee.exists() and not env.inj


def test_emule_rapport_sans_texte_attaquant(env):
    cat = env.catalogue([("udp", "attaque", "observee")])
    env.passer(cat, _Gestes([(U, {"cible": "192.0.2.5"})]))
    r = env.rapport()
    assert r["emulations"][0] == {"commande_id": U, "effet": "attaque", "statut": "injectee",
                                  "arguments": {"cible": "192.0.2.5"}, "t": r["emulations"][0]["t"]}
