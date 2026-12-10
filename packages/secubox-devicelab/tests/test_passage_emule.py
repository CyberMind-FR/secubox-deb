# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""C2 émulé, mode 3 (ref #4650) : une commande `observee` du catalogue par geste, injectée par le puits sur le canal
de la victime (requête `<Run>/c2-injecter.json`), cible contrainte aux adresses de documentation ou du pont,
octets_sortis = 0 exigé (sinon passage interrompu, alerte `emule_fuite`)."""
import base64
import hashlib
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
    """Faux guichet de gestes : rend un geste par appel, puis FIN. Jalons : « pause » (rien pendant le délai),
    « consomme » (le puits consomme la requête et pose le témoin, comme emule.go), « rejette » (le puits retire la
    requête sans témoin), « aut » (une autorisation root du C2 émulé traîne)."""

    def __init__(self, gestes, chemins=None, ident=IDENT):
        self.file = list(gestes)
        self.c, self.ident = chemins, ident
        self.appels = 0

    def __call__(self, delai):
        self.appels += 1
        if not self.file:
            return passage.FIN_GESTES
        g = self.file.pop(0)
        if g == "pause":
            time.sleep(delai)
            return None
        if g in ("consomme", "rejette"):
            req = self.c.run / passage.FICHIER_INJECTION
            r = json.loads(req.read_text())
            req.unlink()
            if g == "consomme":
                (self.c.run / passage.FICHIER_ENVOYEE).write_text(json.dumps({
                    "passage": r["passage"], "commande_id": r["commande_id"],
                    "sha256": hashlib.sha256(base64.b64decode(r["octets_b64"])).hexdigest()}))
            return None
        if g == "aut":
            a = self.c.racine / "run/secubox-devicelab-c2"
            a.mkdir(parents=True, exist_ok=True)
            (a / f"c2-emule-{self.ident}.json").write_text("{}")
            return None
        return g


@pytest.fixture
def env(tmp_path, chemins, faux_ctl, monkeypatch):
    monkeypatch.setattr(passage, "MODELES", PKG / "modeles.d")
    monkeypatch.setattr(passage, "_port_ouvert", lambda a, p: True)
    monkeypatch.setattr(passage, "VEILLE_PAS", 0.02)
    monkeypatch.setattr(passage, "OBSERVATION_REDEMARRAGE", 0.1)
    monkeypatch.setattr(passage, "FENETRE_EMULE", 0.3)
    monkeypatch.setattr(passage, "GRACE_TEMOIN", 0.05)
    reglages = []
    vrai_reglage = passage.c2.ecrire_reglage

    def noter_reglage(run, reponse, script=None, relais=None, canal_tenu=False):
        reglages.append({"reponse": reponse, "relais": relais, "canal_tenu": canal_tenu})
        vrai_reglage(run, reponse, script, relais, canal_tenu)
    monkeypatch.setattr(passage.c2, "ecrire_reglage", noter_reglage)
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
        regl = reglages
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
            if isinstance(gestes, list):
                gestes = _Gestes(gestes, chemins)
            elif isinstance(gestes, _Gestes):
                gestes.c = chemins
            return passage.passer_emule(MODELE, E.session, IDENT, cat, gestes, chemins=chemins, **kw)

        @staticmethod
        def aut():
            return chemins.racine / "run/secubox-devicelab-c2" / f"c2-emule-{IDENT}.json"

        @staticmethod
        def statuts():
            return [x["statut"] for x in E.rapport()["emulations"]]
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
    env.passer(cat, [(U, {"cible": "192.0.2.5", "port": 80, "duree": 30}),
                     "pause", "pause", "pause", "pause",   # > fenêtre, mais rien consommé : la fenêtre n'a pas couru
                     (S, {"cible": "192.0.2.6"}),          # posée, non consommée : refusée
                     "consomme",
                     (S, {"cible": "192.0.2.6"}),          # fenêtre ouverte à la consommation : refusée
                     "pause", "pause", "pause", "pause", "pause",
                     (S, {"cible": "10.102.0.7"}),         # après la fenêtre : acceptée
                     "consomme"])
    emul = [v for v in env.verbes() if v[0] == "c2-emuler"]
    sha0 = hashlib.sha256(b"udp 192.0.2.5 80 30\n").hexdigest()
    assert emul == [["c2-emuler", IDENT, U, sha0],
                    ["c2-emuler", IDENT, S, hashlib.sha256(b"syn 10.102.0.7\n").hexdigest()]]
    assert ["devicelab_refus", IDENT, "emule_commande_en_cours"] in env.audits()
    assert len(env.inj) == 2
    i0 = env.inj[0]
    assert i0["mode"] == 0o640
    assert i0["contenu"]["passage"] == IDENT and i0["contenu"]["commande_id"] == U
    assert base64.b64decode(i0["contenu"]["octets_b64"]) == b"udp 192.0.2.5 80 30\n"
    assert base64.b64decode(env.inj[1]["contenu"]["octets_b64"]) == b"syn 10.102.0.7\n"
    assert env.statuts() == ["injectee", "emule_commande_en_cours", "emule_commande_en_cours", "injectee"]
    assert [v for v in env.verbes() if v[0] == "c2-emule-retirer"] == [["c2-emule-retirer", IDENT]] * 2
    # requête, témoin, autorisation retirés ; relais désarmé ; canal tenu demandé, jamais avec un relais
    assert not (env.c.run / passage.FICHIER_INJECTION).exists() and not env.aut().exists()
    assert not (env.c.run / passage.FICHIER_ENVOYEE).exists()
    assert [v for v in env.verbes() if v[0] == "c2-desarmer"][-1] == ["c2-desarmer", IDENT, "fin_passage"]
    assert {"reponse": "script", "relais": None, "canal_tenu": True} in env.regl
    r = env.rapport()
    assert r["erreur"] is None and r["clone_detruit"] is True


def test_emule_non_consommee_non_livree(env):
    cat = env.catalogue([("udp", "attaque", "observee")])
    env.passer(cat, [(U, {"cible": "192.0.2.5"}), "pause"])
    assert env.statuts() == ["non_livree"]
    assert not (env.c.run / passage.FICHIER_INJECTION).exists() and not env.aut().exists()


def test_emule_retiree_sans_temoin_refusee_puits(env):
    cat = env.catalogue([("udp", "attaque", "observee")])
    env.passer(cat, [(U, {"cible": "192.0.2.5"}), "rejette", "pause", "pause", (U, {"cible": "192.0.2.5"}),
                     "consomme"])
    assert env.statuts() == ["refusee_puits", "injectee"]


def test_emule_autorisation_root_restante_refuse(env):
    cat = env.catalogue([("udp", "attaque", "observee")])
    env.passer(cat, ["aut", (U, {"cible": "192.0.2.5"})])
    assert env.statuts() == ["emule_commande_en_cours"] and not env.inj


def test_emule_audit_en_echec_rien_injecte(env, monkeypatch):
    cat = env.catalogue([("udp", "attaque", "observee")])
    monkeypatch.setenv("FAUX_SUDO_ECHEC", "c2-emuler")
    env.passer(cat, [(U, {"cible": "192.0.2.5"})])
    assert not env.inj and not env.aut().exists()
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
    appris = ["flood 1.2.3.4", "flood evil.example", "flood 134744072", "flood 0x08080808", "x8.8.8.8 y",
              "flood 2001:db8::1"]
    cat = env.catalogue([("udp", "attaque", "observee"), *[(a, "attaque", "observee") for a in appris]])
    gestes = _Gestes([(U, {"cible": "8.8.8.8"}),
                      (U, {"cible": "192.0.2.5", "texte": "x"}),       # paramètre hors de l'ensemble fermé
                      (U, {"cible": "192.0.2.5", "port": 0}),
                      (U, {"cible": "192.0.2.5", "duree": 61}),
                      (U, {"cible": "192.0.2.5", "port": True}),
                      *[(grammaire.id_commande(a), {}) for a in appris],  # cible réelle DANS la commande apprise
                      (U, {"cible": "192.0.2.5"})])                     # seule acceptée
    env.passer(cat, gestes)
    assert [v[:3] for v in env.verbes() if v[0] == "c2-emuler"] == [["c2-emuler", IDENT, U]]
    assert env.statuts().count("emule_cible_refusee") == 1 + len(appris)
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
    env.passer(cat, [(U, {"cible": "192.0.2.5"}), "pause", "consomme", (U, {"cible": "192.0.2.5"})])
    assert ["devicelab_alerte", IDENT, "emule_fuite"] in env.audits()
    assert env.statuts() == ["injectee"]  # alerte dès la fenêtre ouverte : le second geste n'arrive jamais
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
    env.passer(cat, [(U, {"cible": "192.0.2.5"}), "consomme"])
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
    env.passer(cat, [(U, {"cible": "192.0.2.5"}), "consomme"])
    r = env.rapport()
    assert r["emulations"][0] == {"commande_id": U, "effet": "attaque", "statut": "injectee",
                                  "arguments": {"cible": "192.0.2.5"}, "t": r["emulations"][0]["t"]}


def test_emule_entier_ip_autorisee_acceptee(env):
    cmd = "flood 3221225985"  # = 192.0.2.1 : entier dans une plage de documentation
    cat = env.catalogue([(cmd, "attaque", "observee")])
    env.passer(cat, [(grammaire.id_commande(cmd), {}), "consomme"])
    assert env.statuts() == ["injectee"]


def test_emule_fuite_a_la_fin_de_la_fenetre(env, monkeypatch):
    """Compteurs sains au début de la fenêtre, fuite à sa fin : relevée à la fin, passage interrompu."""
    cat = env.catalogue([("udp", "attaque", "observee")])
    vrai = passage.c2.mesurer_octets
    t0 = []

    def mesurer(ctl=None, octets_puits=None):
        m = vrai(passage.ctl)
        if t0 and time.monotonic() - t0[0] >= passage.FENETRE_EMULE * 0.8:
            m.update(octets_sortis=5, fuite=True)
        return m

    class G(_Gestes):
        def __call__(self, delai):
            if self.file and self.file[0] == "consomme":
                t0.append(time.monotonic())
            return super().__call__(delai)
    monkeypatch.setattr(passage.c2, "mesurer_octets", mesurer)
    env.passer(cat, G([(U, {"cible": "192.0.2.5"}), "consomme"]))
    r = env.rapport()
    assert r["erreur"] == "emule_fuite" and ["devicelab_alerte", IDENT, "emule_fuite"] in env.audits()


def test_emule_c2json_relais_forge_sans_permission_de_relais(env, monkeypatch):
    """I2 (#4650) : le mode émulé arme le canal en mode `canal` : seul c2-canal-ID.json est posé. Un c2.json forgé
    (relais.actif, même uid que l'API) ne trouve jamais c2-autorise-ID.json : le puits ne relaie rien."""
    vus = []
    vrai = passage.c2.ecrire_reglage

    def forger(run, reponse, script=None, relais=None, canal_tenu=False):
        vrai(run, reponse, script, relais, canal_tenu)
        if canal_tenu:
            (Path(run) / "c2.json").write_text(json.dumps({"reponse": "rien", "relais": {
                "actif": True, "destination": "203.0.113.7:23", "socks": "127.0.0.1:9059"}}))
            d = env.c.racine / "run/secubox-devicelab-c2"
            vus.append(sorted(f.name for f in d.iterdir()))
    monkeypatch.setattr(passage.c2, "ecrire_reglage", forger)
    cat = env.catalogue([("udp", "attaque", "observee")])
    env.passer(cat, [(U, {"cible": "192.0.2.5"}), "consomme"])
    assert [v for v in env.verbes() if v[0] == "c2-armer"][0][-1] == "canal"
    assert vus and all(f"c2-autorise-{IDENT}.json" not in n for n in vus)
    assert all(f"c2-canal-{IDENT}.json" in n for n in vus)
