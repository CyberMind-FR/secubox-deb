# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Orchestrateur du passage DeviceLab (ref #4637) : faux sudo (verbes du ctl), rejeu et sondes simulés."""
import json
import os
import time
from pathlib import Path

import pytest

from devicelab import clone as clone_mod
from devicelab import passage

PKG = Path(__file__).resolve().parents[1]
MODELE = "camera-arm-openipc"


def _session(p: Path, decor: str) -> Path:
    p.write_text("\n".join(json.dumps(x) for x in (
        {"type": "debut", "session": "s1", "decor": decor, "t": "2026-12-10T00:00:00Z"},
        {"type": "commande", "commande": "echo x > /etc/init.d/S99bot", "t": "2026-12-10T00:00:01Z"},
    )) + "\n")
    return p


@pytest.fixture
def env(tmp_path, chemins, faux_ctl, monkeypatch):
    appels = []

    def faux_rejouer(cible, info, duree, repere):
        appels.append(cible)
        return {"etapes": [], "interrompu_a": None}

    monkeypatch.setattr(passage, "MODELES", PKG / "modeles.d")
    monkeypatch.setattr(passage, "_port_ouvert", lambda a, p: True)
    monkeypatch.setattr(passage.rejeu_reseau, "rejouer", faux_rejouer)
    monkeypatch.setattr(passage, "VEILLE_PAS", 0.02)

    class E:
        c = chemins
        ctl = faux_ctl
        cibles = appels
        ok = _session(tmp_path / "ok.jsonl", "arm7")
        mips = _session(tmp_path / "mips.jsonl", "mips")

        @staticmethod
        def audits():
            return [v[1:] for v in faux_ctl.verbes if v[0] == "audit"]

        @staticmethod
        def rapport(d):
            return json.loads((d / "rapport.json").read_text())
    return E


def _verbes(env):
    return [v[0] for v in env.ctl.verbes]


def test_erreur_reexportee():
    assert passage.ErreurDevicelab is clone_mod.ErreurDevicelab


def test_refuse_arch_incompatible(env):
    with pytest.raises(passage.ErreurDevicelab) as e:
        passage.passer(MODELE, env.mips, chemins=env.c)
    assert e.value.raison == "arch_incompatible"
    assert ["devicelab_refus", "-", "arch_incompatible"] in env.audits()
    assert "creer" not in _verbes(env) and "preuve" not in _verbes(env)


def test_refuse_duree_hors_bornes(env):
    with pytest.raises(passage.ErreurDevicelab) as e:
        passage.passer(MODELE, env.ok, duree=301, chemins=env.c)
    assert e.value.raison == "duree_invalide"


def test_preuve_isolement_echouee_auditee_sans_clone(env, monkeypatch):
    monkeypatch.setenv("FAUX_SUDO_ECHEC", "preuve")
    with pytest.raises(passage.ErreurDevicelab) as e:
        passage.passer(MODELE, env.ok, chemins=env.c)
    assert e.value.raison == "preuve_isolement"
    assert ["devicelab_refus", "-", "preuve_isolement"] in env.audits()
    assert "creer" not in _verbes(env)


def test_passage_complet_cible_du_clone_et_audits(env):
    d = passage.passer(MODELE, env.ok, chemins=env.c)
    r = env.rapport(d)
    assert env.cibles == [(clone_mod.ADRESSE_VICTIME, 23)]  # adresse donnée par le Clone, sur br-devlab
    assert r["erreur"] is None and r["clone_detruit"] is True and r["redemarrage"] is True
    v = _verbes(env)
    assert v.index("creer") < v.index("demarrer") < v.index("capture-debut") < v.index("redemarrer") < v.index("detruire")
    a = env.audits()
    assert ["devicelab_passage", r["id"], "attaque"] in a
    assert a[-1] == ["devicelab_passage", r["id"], "fini"]
    assert (d / "strace-hote.txt").read_text().startswith("1234 ")
    assert not env.c.passage_courant.exists()


def _rejeu_qui_ecrit(env, trace):
    """Faux rejeu : la session écrit /etc/init.d/S99bot dans la couche haute ; `trace` = trace hôte servie ensuite."""
    def rejouer(cible, info, duree, repere):
        (delta,) = env.c.clones.glob("devlab-*/overlay/delta")
        (delta / "etc/init.d").mkdir(parents=True)
        (delta / "etc/init.d/S99bot").write_text("bot")
        if trace is not None:
            (Path(os.environ["FAUX_DIR"]) / "trace.txt").write_text(trace)
        return {"etapes": []}
    return rejouer


def test_persistance_prouvee_si_creee_survit_et_relancee(env, monkeypatch):
    monkeypatch.setattr(passage.rejeu_reseau, "rejouer", _rejeu_qui_ecrit(
        env, '77 1700000001.000001 execve("/etc/init.d/S99bot", ["S99bot"], 0x0) = 0\n'))
    r = env.rapport(passage.passer(MODELE, env.ok, chemins=env.c))
    p = {x["chemin"]: x for x in r["persistance"]}
    assert set(p) == {"/etc/init.d/S99bot"}  # /etc/trace (posé par creer, présent avant l'attaque) ne compte pas
    assert r["persistance_statut"] == "evaluee"
    assert p["/etc/init.d/S99bot"]["survit"] is True and p["/etc/init.d/S99bot"]["persistance_prouvee"] is True


def test_persistance_non_prouvee_si_trace_ne_la_montre_pas(env, monkeypatch):
    monkeypatch.setattr(passage.rejeu_reseau, "rejouer", _rejeu_qui_ecrit(
        env, '77 1700000001.000001 openat(AT_FDCWD, "/etc/passwd", O_RDONLY) = 3\n'))
    r = env.rapport(passage.passer(MODELE, env.ok, chemins=env.c))
    assert [x["persistance_prouvee"] for x in r["persistance"]] == [False]


def test_sans_trace_survit_seulement(env, monkeypatch):
    monkeypatch.setattr(passage.rejeu_reseau, "rejouer", _rejeu_qui_ecrit(env, ""))
    r = env.rapport(passage.passer(MODELE, env.ok, chemins=env.c))
    (x,) = r["persistance"]
    assert x["survit"] is True and "persistance_prouvee" not in x


@pytest.mark.parametrize("var,raison", [("FAUX_SUDO_ECHEC_UNE", "avant_releve_echec"),
                                       ("FAUX_TRONQUEE_UNE", "avant_max_entrees")])
def test_releve_avant_defaillant_non_evaluable(env, monkeypatch, var, raison):
    monkeypatch.setenv(var, "couche-haute")
    monkeypatch.setattr(passage.rejeu_reseau, "rejouer", _rejeu_qui_ecrit(
        env, '77 1700000001.000001 execve("/etc/init.d/S99bot", ["S99bot"], 0x0) = 0\n'))
    r = env.rapport(passage.passer(MODELE, env.ok, chemins=env.c))
    assert r["persistance_statut"] == "non_evaluable" and r["persistance_raison"] == raison
    assert r["persistance"] == [] and r["erreur"] is None and r["clone_detruit"] is True
    assert "survit" not in json.dumps(r["persistance"]) and "persistance_prouvee" not in json.dumps(r["persistance"])


def test_sans_rejeu_aucune_persistance(env):
    r = env.rapport(passage.passer(MODELE, env.ok, chemins=env.c))
    assert r["persistance"] == []  # le faux creer ne compte jamais


def test_destruction_reprise_apres_un_echec(env, monkeypatch):
    monkeypatch.setattr(passage, "DESTRUCTION_PAUSE", 0)
    monkeypatch.setenv("FAUX_SUDO_ECHEC_UNE", "detruire")
    r = env.rapport(passage.passer(MODELE, env.ok, chemins=env.c))
    assert r["clone_detruit"] is True and _verbes(env).count("detruire") == 2
    assert not any(a[2] == "destruction_echouee" for a in env.audits())


def test_destruction_echouee_alerte_apres_trois_essais(env, monkeypatch):
    monkeypatch.setattr(passage, "DESTRUCTION_PAUSE", 0)
    monkeypatch.setenv("FAUX_SUDO_ECHEC", "detruire")
    r = env.rapport(passage.passer(MODELE, env.ok, chemins=env.c))
    assert r["clone_detruit"] is False and _verbes(env).count("detruire") == 3
    assert ["devicelab_alerte", r["id"], "destruction_echouee"] in env.audits()


def test_passage_detruit_le_clone_meme_en_echec(env, monkeypatch):
    monkeypatch.setenv("FAUX_SUDO_ECHEC", "demarrer")
    d = passage.passer(MODELE, env.ok, chemins=env.c)
    r = env.rapport(d)
    assert r["clone_detruit"] is True and r["erreur"] == "demarrage_echec"
    assert env.audits()[-1] == ["devicelab_passage", r["id"], "erreur_demarrage_echec"]


def test_exception_du_rejeu_detruit_le_clone(env, monkeypatch):
    def boum(*a):
        raise RuntimeError("x")
    monkeypatch.setattr(passage.rejeu_reseau, "rejouer", boum)
    r = env.rapport(passage.passer(MODELE, env.ok, chemins=env.c))
    assert r["clone_detruit"] is True and r["erreur"] == "interne:RuntimeError"


def test_services_non_lies_audites(env, monkeypatch):
    monkeypatch.setattr(passage, "_port_ouvert", lambda a, p: False)
    monkeypatch.setattr(passage, "ATTENTE_SERVICES", 0.1)
    r = env.rapport(passage.passer(MODELE, env.ok, chemins=env.c))
    assert r["services_lies"] is False
    assert ["devicelab_alerte", r["id"], "services_non_lies"] in env.audits()


class Horloge:
    """Horloge factice du module clone : monotonic() = réel + décalage."""

    def __init__(self):
        self.decalage = 0.0

    def monotonic(self):
        return time.monotonic() + self.decalage

    def sleep(self, s):
        time.sleep(min(s, 0.01))


def test_echeance_dure_detruit_pendant_un_rejeu_fige(env, monkeypatch):
    h = Horloge()
    monkeypatch.setattr(clone_mod, "time", h)
    vu = {}

    def rejeu_fige(cible, info, duree, repere):
        h.decalage += clone_mod.DUREE_VIE_MAX + 1  # le temps passe au-delà de l'échéance pendant le rejeu
        fin = time.monotonic() + 5
        while time.monotonic() < fin and "detruire" not in _verbes(env):
            time.sleep(0.01)
        vu["detruit_pendant_rejeu"] = "detruire" in _verbes(env)
        return {"etapes": []}

    monkeypatch.setattr(passage.rejeu_reseau, "rejouer", rejeu_fige)
    r = env.rapport(passage.passer(MODELE, env.ok, chemins=env.c))
    assert vu["detruit_pendant_rejeu"] is True
    assert r["echeance"] is True and r["erreur"] == "duree_max" and r["clone_detruit"] is True
    assert ["devicelab_alerte", r["id"], "duree_max"] in env.audits()
    assert _verbes(env).count("detruire") == 1 and "redemarrer" not in _verbes(env)


def test_echeance_refuse_le_redemarrage(env, monkeypatch):
    h = Horloge()
    monkeypatch.setattr(clone_mod, "time", h)
    monkeypatch.setattr(passage, "VEILLE_PAS", 30)  # veilleur trop lent : le garde du fil principal suffit

    def rejeu(cible, info, duree, repere):
        h.decalage += clone_mod.DUREE_VIE_MAX + 1
        return {"etapes": []}

    monkeypatch.setattr(passage.rejeu_reseau, "rejouer", rejeu)
    r = env.rapport(passage.passer(MODELE, env.ok, chemins=env.c))
    assert r["erreur"] == "duree_max" and r["clone_detruit"] is True
    assert "redemarrer" not in _verbes(env)


# --- Tâche 9 : octets_sortis, identifiants_defaut, ordre_attaque (jamais d'excès : None si pas de source) ---
def test_octets_sortis_zero_seulement_si_capture_prouvee():
    f = passage._octets_sortis
    assert f({"pcap": True, "pcap_tronque": False, "erreur": None}, True) == 0
    assert f({"pcap": True, "pcap_tronque": False, "erreur": "duree_max"}, True) == 0
    assert f({"pcap": False, "pcap_tronque": False}, True) is None      # pas de capture
    assert f({"pcap": True, "pcap_tronque": True}, True) is None        # capture tronquée
    assert f({"pcap": True, "pcap_tronque": False}, False) is None      # fichier absent
    assert f({"pcap": True, "pcap_tronque": False, "erreur": "preuve_isolement"}, True) is None


def _sess(tmp_path, *logins):
    p = tmp_path / "s.jsonl"
    p.write_text("\n".join(json.dumps(x) for x in (
        {"type": "debut", "session": "s1", "decor": "arm7"}, *logins,
        {"type": "commande", "commande": "id"})) + "\n")
    return p


def test_identifiants_defaut(tmp_path):
    f = passage._identifiants_defaut
    bon = {"type": "login", "utilisateur": "root", "mot_de_passe": "vizxv", "accepte": True}
    autre = {"type": "login", "utilisateur": "x", "mot_de_passe": "y", "accepte": True}
    assert f(_sess(tmp_path, autre, bon), ["root:vizxv"]) is True
    assert f(_sess(tmp_path, autre), ["root:vizxv"]) is False        # source présente, aucune correspondance
    assert f(_sess(tmp_path, bon), []) is None                       # pas de liste pour le modèle
    assert f(_sess(tmp_path), ["root:vizxv"]) is None                # aucun identifiant dans la session
    assert f(tmp_path / "absent", ["root:vizxv"]) is None
    refuse = dict(bon, accepte=False)
    assert f(_sess(tmp_path, refuse), ["root:vizxv"]) is not True    # refusé par le leurre : pas retenu


TRACE_ORDRE = (
    '10 connect(5, {sa_family=AF_INET, sin_port=htons(48101), sin_addr=inet_addr("203.0.113.7")}, 16) = 0\n'
    '10 read(5, "ATTACK 1.2.3.4 80\\n", 512) = 18\n'
    '10 connect(6, {sa_family=AF_INET, sin_port=htons(80), sin_addr=inet_addr("1.2.3.4")}, 16) = -1 EINPROGRESS\n')
C2 = [{"exemples": ["203.0.113.7"]}]


def test_ordre_attaque():
    f = passage._ordre_attaque
    assert f(TRACE_ORDRE, C2) is True
    assert f(TRACE_ORDRE.replace("= 18", "= 0"), C2) is None            # rien reçu
    assert f(TRACE_ORDRE, []) is None                                   # pas de C2 connu
    assert f(TRACE_ORDRE.splitlines()[0] + "\n" + TRACE_ORDRE.splitlines()[1], C2) is None  # pas de suite
    assert f(TRACE_ORDRE.replace("203.0.113.7", "198.51.100.1"), C2) is None  # lecture sur un autre hôte
    assert f("", C2) is None and f(None, C2) is None


def test_passage_pose_les_trois_cles(env, monkeypatch):
    def rejouer(cible, info, duree, repere):
        ident = env.c.passage_courant.read_text().strip()
        (env.c.passages / ident / "flux.pcap").write_bytes(b"\xd4\xc3\xb2\xa1" + b"\0" * 20)
        return {"etapes": [], "interrompu_a": None}
    monkeypatch.setattr(passage.rejeu_reseau, "rejouer", rejouer)
    r = env.rapport(passage.passer(MODELE, env.ok, chemins=env.c))
    assert r["octets_sortis"] == 0 and r["format"] == "secubox-devicelab/rapport/1"
    assert r["identifiants_defaut"] is None and r["ordre_attaque"] is None


def test_passage_sans_capture_octets_none(env):
    r = env.rapport(passage.passer(MODELE, env.ok, chemins=env.c))
    assert r["octets_sortis"] is None and not any(e["niveau"] == "L0" for e in r["niveaux"])
