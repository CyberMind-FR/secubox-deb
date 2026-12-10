# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Tâche 8 (#4650) : catalogue de grammaire C2, ajout seul."""
import json
import os
import stat

import pytest

from devicelab import grammaire as g

PREUVE = {"passage": "20261210100000-0123abcd",
          "ordre_attaque": {"segment": {"echange": "c2/1-10.66.0.2_4444.echange.json", "index": 3, "t_ms": 800},
                            "ts": 1796896801.5, "comportement": "attaque",
                            "preuves": [{"dest": "198.51.100.9", "port": 80}]}}


def _p(**kw):
    o = dict(PREUVE["ordre_attaque"], **kw)
    return {"passage": PREUVE["passage"], "ordre_attaque": o}


def _entree(cmd="attack", **kw):
    e = {"commande": cmd, "effet": "attaque", "reponse_attendue": None, "source": "statique",
         "etat": "hypothese", "preuves": []}
    e.update(kw)
    return e


@pytest.fixture
def cat(tmp_path):
    return tmp_path / "grammaires" / "mirai" / ("ab" * 8 + ".jsonl")


def _id(cmd):
    return g.id_commande(cmd)


def _lignes(cat):
    return cat.read_text().splitlines()


def test_ajouter_est_append_only(cat):
    g.ajouter(cat, _entree("attack"))
    avant = cat.read_bytes()
    g.ajouter(cat, _entree("scan", effet="balayage"))
    apres = cat.read_bytes()
    assert apres.startswith(avant)
    ls = _lignes(cat)
    assert json.loads(ls[0]) == {"format": g.FORMAT, "famille": "mirai", "empreinte": "ab" * 8}
    assert len(ls) == 3
    assert stat.S_IMODE(cat.stat().st_mode) == 0o640
    assert stat.S_IMODE(cat.parent.stat().st_mode) == 0o750
    assert json.loads(ls[1])["id"] == _id("attack")


def test_hypothese_devient_observee_seulement_avec_preuve(cat):
    g.ajouter(cat, _entree("attack"))
    for mauvaise in (None, {}, "oui", {"passage": "p"}, {"passage": "", "ordre_attaque": PREUVE["ordre_attaque"]},
                     {"passage": "p", "ordre_attaque": {"segment": 1}},
                     dict(_p(), passage="p-20261210-1"), _p(comportement="rien"), _p(comportement="balayage"),
                     _p(segment=3), _p(segment={"echange": "x", "index": "1", "t_ms": 1}), _p(ts="hier"),
                     _p(ts=True), _p(preuves=[]), _p(preuves=1), _p(preuves="x")):
        with pytest.raises(g.GrammaireRefuse):
            g.confirmer(cat, _id("attack"), mauvaise)
    assert g.etat_courant(cat)[_id("attack")]["etat"] == "hypothese"
    avant = cat.read_bytes()
    g.confirmer(cat, _id("attack"), PREUVE)
    assert cat.read_bytes().startswith(avant)  # rien réécrit
    cur = g.etat_courant(cat)[_id("attack")]
    assert cur["etat"] == "observee" and cur["preuves"] == PREUVE
    with pytest.raises(g.GrammaireRefuse):
        g.confirmer(cat, "inconnue", PREUVE)
    with pytest.raises(g.GrammaireRefuse):  # observee d'emblée sans preuve
        g.ajouter(cat, _entree("x", etat="observee"))


def test_observation_contraire_ajoute_une_entree(cat):
    g.ajouter(cat, _entree("attack"))
    g.confirmer(cat, _id("attack"), PREUVE)
    avant = _lignes(cat)
    g.ajouter(cat, _entree("attack", effet="balayage", source="dynamique", etat="observee",
                           preuves=_p(comportement="balayage")))
    apres = _lignes(cat)
    assert apres[:len(avant)] == avant and len(apres) == len(avant) + 1
    assert g.etat_courant(cat)[_id("attack")]["effet"] == "balayage"


def test_deriver_statique_marque_hypothese():
    ex = [{"chemin": "/tmp/bot", "genre": "texte", "sha256": "ab" * 32,
           "lignes": ["strings: ATTACK flood", "wget http://x/y", "rien du tout"]},
          {"chemin": "/tmp/v", "genre": "vide", "lignes": ["vide"]}]
    out = g.deriver_statique(ex)
    assert out and all(e["source"] == "statique" and e["etat"] == "hypothese" for e in out)
    assert {"attack", "flood", "wget"} <= {e["commande"] for e in out}
    assert all(e["id"] == _id(e["commande"]) for e in out)
    for e in out:
        g.valider_entree(e)
    assert g.deriver_statique(ex) == out  # déterministe


def test_deriver_statique_borne_et_pur():
    ex = [{"chemin": "/b", "genre": "texte", "lignes": [f"x{i} scan " + "attack " * 3 for i in range(5000)]}]
    assert len(g.deriver_statique(ex)) <= g.ENTREES_MAX
    assert g.deriver_statique([]) == [] and g.deriver_statique(None) == []
    assert g.deriver_statique([{"lignes": "pas une liste"}, "x", {"lignes": [None, 3]}]) == []


def test_id_valide_et_derive():
    assert g.id_commande("attack") != "attack" and g._ID.fullmatch(g.id_commande("attack"))
    assert len(g.id_commande("attack").rsplit("_", 1)[1]) == 16
    i = g.id_commande("ATTACK é ../x\n")
    assert g._ID.fullmatch(i) and i == g.id_commande("ATTACK é ../x\n")
    assert g.id_commande("A") != g.id_commande("a!")
    assert g._ID.fullmatch(g.id_commande("é" * 200))


def test_refuse_entree_invalide(cat):
    for e in (_entree(""), _entree("a" * 257), _entree("é" * 129), _entree(effet="x"), _entree(source="x"),
              _entree(etat="x"), _entree(id="Bad-ID"), _entree(id="a" * 33), _entree(id="a\n"), _entree(id="attack"),
              _entree(reponse_attendue="r" * 257), _entree(preuves=[{"x": "y" * 70000}]), "texte"):
        with pytest.raises(g.GrammaireRefuse):
            g.ajouter(cat, e)
    assert not cat.exists()


def test_refuse_lien_symbolique(cat, tmp_path):
    cat.parent.mkdir(parents=True)
    cible = tmp_path / "cible"
    cible.write_text("")
    cat.symlink_to(cible)
    with pytest.raises(g.GrammaireRefuse):
        g.ajouter(cat, _entree())
    assert cible.read_text() == ""
    with pytest.raises(g.GrammaireRefuse):
        g.charger(cat)


def test_refuse_noms_de_catalogue(tmp_path):
    for p in (tmp_path / "..x" / "e.jsonl", tmp_path / "f" / "e e.jsonl", tmp_path / "f" / "e.json"):
        with pytest.raises(g.GrammaireRefuse):
            g.ajouter(p, _entree())


def test_plafond_de_fichier(cat, monkeypatch):
    monkeypatch.setattr(g, "FICHIER_MAX", 600)
    g.ajouter(cat, _entree("a"))
    with pytest.raises(g.GrammaireRefuse):
        for i in range(50):
            g.ajouter(cat, _entree(f"c{i}"))
    assert cat.stat().st_size <= 600


def test_unicode_separateurs_de_ligne_ne_cassent_pas_le_catalogue(cat):
    for i, c in enumerate(("a\u2028b", "c\u2029d", "e\u0085f", "g\u000bh\u000ci\u001ck")):
        g.ajouter(cat, _entree(c, reponse_attendue=c, preuves=[c]))
    assert {e["commande"] for e in g.charger(cat)} == {"a\u2028b", "c\u2029d", "e\u0085f", "g\u000bh\u000ci\u001ck"}
    assert all(b"\xe2\x80" not in l and b"\xc2" not in l for l in cat.read_bytes().split(b"\n"))
    g.confirmer(cat, _id("a\u2028b"), PREUVE)


def test_fragment_final_ignore_puis_ferme_par_reprise(cat):
    g.ajouter(cat, _entree("attack"))
    with open(cat, "ab") as f:
        f.write(b'{"id":"x","comm')  # écriture interrompue
    assert [e["commande"] for e in g.charger(cat)] == ["attack"]
    g.ajouter(cat, _entree("scan", effet="balayage"))
    assert [e["commande"] for e in g.charger(cat)] == ["attack", "scan"]
    ls = cat.read_bytes().split(b"\n")
    assert b'{"type":"reprise"}' in ls and cat.read_bytes().endswith(b"\n")
    g.ajouter(cat, _entree("kill", effet="arret"))  # le marqueur ne gêne plus rien
    assert len(g.charger(cat)) == 3


def test_fragment_valide_non_termine_ecarte_apres_reprise(cat):
    g.ajouter(cat, _entree("attack"))
    ligne = json.dumps(dict(_entree("scan", effet="balayage"), id=_id("scan"))).encode()
    with open(cat, "ab") as f:
        f.write(ligne)  # entrée complète mais sans \n final : jamais comptée
    assert [e["commande"] for e in g.charger(cat)] == ["attack"]
    g.ajouter(cat, _entree("kill", effet="arret"))
    assert [e["commande"] for e in g.charger(cat)] == ["attack", "kill"]


def test_ligne_interieure_malformee_sautee_et_comptee(cat):
    g.ajouter(cat, _entree("attack"))
    with open(cat, "ab") as f:
        f.write(b"zzz\n")
    ent, ign = g.charger_diagnostic(cat)
    assert [e["commande"] for e in ent] == ["attack"] and ign == 1
    assert g.ajouter(cat, _entree("scan", effet="balayage"))
    assert [e["commande"] for e in g.charger(cat)] == ["attack", "scan"]
    assert g.charger_diagnostic(cat)[1] == 1


def test_n1a_reprise_interrompue_apres_un_octet(cat):
    g.ajouter(cat, _entree("attack"))
    with open(cat, "ab") as f:
        f.write(b'{"id":"tor')  # écriture interrompue
        f.write(b"\n")  # reprise coupée après son premier octet
    assert [e["commande"] for e in g.charger(cat)] == ["attack"]
    g.ajouter(cat, _entree("scan", effet="balayage"))
    assert [e["commande"] for e in g.charger(cat)] == ["attack", "scan"]


def test_n1b_reprise_interrompue_en_plein_marqueur(cat):
    g.ajouter(cat, _entree("attack"))
    with open(cat, "ab") as f:
        f.write(b'{"id":"tor\n{"type":"rep')
    ent, ign = g.charger_diagnostic(cat)
    assert [e["commande"] for e in ent] == ["attack"] and ign == 2
    g.ajouter(cat, _entree("scan", effet="balayage"))
    assert [e["commande"] for e in g.charger(cat)] == ["attack", "scan"]


def test_n1c_crash_a_la_creation_ne_laisse_rien_de_visible(cat, monkeypatch):
    def plante(src, dst):
        raise OSError("crash")
    monkeypatch.setattr(g.os, "link", plante)
    with pytest.raises(OSError):
        g.ajouter(cat, _entree("attack"))
    monkeypatch.undo()
    assert not cat.exists() and list(cat.parent.iterdir()) == []  # ni catalogue partiel ni temporaire
    assert g.ajouter(cat, _entree("attack"))
    assert [e["commande"] for e in g.charger(cat)] == ["attack"]


def test_creation_atomique_n_ecrase_pas_un_catalogue_publie(cat, monkeypatch):
    g.ajouter(cat, _entree("attack"))
    avant = cat.read_bytes()
    g._creer(cat, "mirai", "ab" * 8)  # cible déjà là : sans effet
    assert cat.read_bytes() == avant and sorted(p.name for p in cat.parent.iterdir()) == [cat.name]


def test_en_tete_partiel_ou_falsifie_refuse(cat):
    g.ajouter(cat, _entree("attack"))
    cat.write_bytes(b'{"format":"secubox-dev')  # falsification : pas d'en-tête terminé
    with pytest.raises(g.GrammaireRefuse):
        g.charger(cat)
    with pytest.raises(g.GrammaireRefuse):
        g.ajouter(cat, _entree("scan", effet="balayage"))
    cat.write_bytes(b'{"format":"autre"}\n')
    with pytest.raises(g.GrammaireRefuse):
        g.charger(cat)


def test_preuves_elements_dicts_et_ts_fini(cat):
    g.ajouter(cat, _entree("attack"))
    for mauvaise in (_p(preuves=[1]), _p(preuves=[{"a": 1}, "x"]), _p(ts=float("inf")), _p(ts=float("nan"))):
        with pytest.raises(g.GrammaireRefuse):
            g.confirmer(cat, _id("attack"), mauvaise)


def test_deriver_statique_ecarte_les_effets_non_confirmables():
    out = g.deriver_statique([{"chemin": "/b", "genre": "texte", "lignes": ["kill stop exit update upgrade die scan"]}])
    assert [e["commande"] for e in out] == ["scan"]


def test_ecriture_courte_est_bouclee(cat, monkeypatch):
    reel = os.write
    monkeypatch.setattr(g.os, "write", lambda fd, b: reel(fd, bytes(b)[:7]))
    g.ajouter(cat, _entree("attack"))
    monkeypatch.undo()
    assert [e["commande"] for e in g.charger(cat)] == ["attack"]


def test_id_doit_correspondre_a_la_commande(cat):
    with pytest.raises(g.GrammaireRefuse):
        g.ajouter(cat, _entree("rm -rf /", id=_id("attack")))
    g.ajouter(cat, _entree("rm -rf /", id=_id("rm -rf /")))
    assert _id("Attack!") != _id("attack!") != _id("attack")
    assert g.id_commande("x" * 200)[:15] == "x" * 15


def test_preuve_doit_prouver_l_effet(cat):
    g.ajouter(cat, _entree("stop", effet="arret"))
    with pytest.raises(g.GrammaireRefuse):  # un ordre « attaque » ne prouve pas un arrêt
        g.confirmer(cat, _id("stop"), PREUVE)
    g.ajouter(cat, _entree("scan", effet="balayage"))
    with pytest.raises(g.GrammaireRefuse):
        g.confirmer(cat, _id("scan"), PREUVE)
    g.confirmer(cat, _id("scan"), _p(comportement="balayage"))


def test_pas_de_retrogradation_ni_de_doublon(cat):
    g.ajouter(cat, _entree("attack"))
    g.confirmer(cat, _id("attack"), PREUVE)
    fige = cat.read_bytes()
    for e in g.deriver_statique([{"chemin": "/b", "genre": "texte", "lignes": ["attack flood"]}]):
        g.ajouter(cat, e)  # re-dérivation
    assert g.etat_courant(cat)[_id("attack")]["etat"] == "observee"
    assert g.ajouter(cat, _entree("attack")) is False
    n = cat.read_bytes()
    assert n.startswith(fige)
    g.ajouter(cat, _entree("attack"))
    assert cat.read_bytes() == n  # rien d'ajouté
    g.confirmer(cat, _id("attack"), PREUVE)
    assert cat.read_bytes() == n


def test_confirmer_garde_le_verrou_pendant_lecture_et_ajout(cat, monkeypatch):
    g.ajouter(cat, _entree("attack"))
    pris = []
    reel = g.fcntl.flock
    monkeypatch.setattr(g.fcntl, "flock", lambda fd, op: (pris.append(op), reel(fd, op))[1])
    g.confirmer(cat, _id("attack"), PREUVE)
    assert pris == [g.fcntl.LOCK_EX]  # un seul verrou exclusif couvre lecture + ajout


def test_ajouts_concurrents(cat):
    import threading
    g.ajouter(cat, _entree("attack"))
    erreurs = []

    def tache(i):
        try:
            g.ajouter(cat, _entree(f"c{i}", effet="inconnu"))
            g.confirmer(cat, _id("attack"), PREUVE)
        except Exception as e:  # pragma: no cover
            erreurs.append(e)
    ts = [threading.Thread(target=tache, args=(i,)) for i in range(12)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert not erreurs and len(g.charger(cat)) == 1 + 12 + 1


def test_repertoires_groupe(cat, monkeypatch):
    appels = []
    monkeypatch.setattr(g, "_gid", lambda: 4242)
    monkeypatch.setattr(g.os, "chown", lambda p, u, gid: appels.append((str(p), gid)))
    monkeypatch.setattr(g.os, "fchown", lambda fd, u, gid: appels.append(("fd", gid)))
    g.ajouter(cat, _entree("attack"))
    assert {a[1] for a in appels} == {4242} and len(appels) == 3


def test_16_threads_creent_le_meme_catalogue(cat):
    import threading
    erreurs = []

    def tache(i):
        try:
            g.ajouter(cat, _entree(f"c{i}", effet="inconnu"))
        except Exception as e:
            erreurs.append(e)
    ts = [threading.Thread(target=tache, args=(i,)) for i in range(16)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert not erreurs
    ent, ign = g.charger_diagnostic(cat)
    assert len(ent) == 16 and ign == 0
    assert [p.name for p in cat.parent.iterdir()] == [cat.name]  # aucun temporaire


def test_temporaire_orphelin_ne_bloque_pas_la_creation(cat):
    cat.parent.mkdir(parents=True)
    vieux = cat.parent / f".{cat.name}.99999.tmp"  # ancien nom à pid
    vieux.write_text("reste")
    recent = cat.parent / f".{cat.name}.abc123.tmp"
    recent.write_text("reste")
    ancien = cat.parent / f".{cat.name}.zzz.tmp"
    ancien.write_text("reste")
    os.utime(ancien, (1, 1))
    assert g.ajouter(cat, _entree("attack"))
    assert [e["commande"] for e in g.charger(cat)] == ["attack"]
    assert not ancien.exists() and recent.exists() and vieux.exists()  # seul le vieux (> 1 h) est balayé
