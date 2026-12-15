# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4762 — noms partagés : sonde croisée (public + maillage), hystérésis, priorité au maître (secours), tourniquet en
option, jamais le dernier nœud retiré, observation qui n'écrit rien, IP hors parc refusée, apex."""
from __future__ import annotations

import hashlib
import importlib.machinery
import importlib.util
import json
import os
import ssl
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "sbin" / "secubox-sites-miroir-partage"
GK1, GK2 = "82.65.224.119", "82.67.100.75"
PARC = {GK1, GK2}
PAGE = b"<!DOCTYPE html><html><body>wall</body></html>"


@pytest.fixture
def pm(tmp_path, monkeypatch):
    monkeypatch.setenv("SECUBOX_SITES_MIROIR_ETAT", str(tmp_path / "etat"))
    monkeypatch.setenv("SECUBOX_AUDIT_LOG", str(tmp_path / "audit.log"))
    (tmp_path / "audit.log").write_text("")
    loader = importlib.machinery.SourceFileLoader("sites_miroir_partage", str(SCRIPT))
    spec = importlib.util.spec_from_loader("sites_miroir_partage", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    os.makedirs(mod.ETAT_DIR)
    return mod


def conf(pm, tmp_path, **k):
    texte = "[partage]\nactif = true\n" + "".join(f"{a} = {json.dumps(v)}\n" for a, v in k.items()) + (
        f'[[partage.noeuds]]\nnom = "gk2"\nip_publique = "{GK2}"\nip_maillage = "10.10.0.1"\n'
        f'[[partage.noeuds]]\nnom = "gk1"\nip_publique = "{GK1}"\nip_maillage = "10.10.0.8"\n')
    f = tmp_path / "sm.toml"
    f.write_text(texte)
    return pm.lire_conf(str(f), parc=PARC)


def audits(tmp_path):
    return [json.loads(x) for x in (tmp_path / "audit.log").read_text().splitlines()]


class Joker:
    """secubox-dns-joker simulé : lire / publier --partage, écritures notées."""

    def __init__(self, publiees):
        self.publiees = dict(publiees)
        self.ecrits = []

    def __call__(self, args):
        if args[0] == "lire":
            return {"ips": self.publiees[args[2]]}
        self.ecrits.append((args[2], args[3]))
        self.publiees[args[2]] = args[3].split(",")
        return {"etat": "modifie"}


def sante(pm, noms):
    """noms : {nom: {noeud: etat}} -> sante.json frais."""
    s = {"ts": pm.maintenant(), "noms": {n: {k: {"etat": v} for k, v in d.items()} for n, d in noms.items()}}
    pm.ecrire_atomique(os.path.join(pm.ETAT_DIR, pm.SANTE), json.dumps(s).encode())


# ── hystérésis ────────────────────────────────────────────────────────────────

def test_hysteresis(pm):
    e = {}
    for _ in range(2):
        e = pm.suivre(e, False, 3, 3)
    assert e["etat"] == "inconnu" and e["echecs"] == 2
    e = pm.suivre(e, False, 3, 3)
    assert e["etat"] == "dehors"
    e = pm.suivre(pm.suivre(e, True, 3, 3), True, 3, 3)
    assert e["etat"] == "dehors"                            # 2 succès ne suffisent pas
    e = pm.suivre(e, False, 3, 3)
    assert e["succes"] == 0 and e["etat"] == "dehors"       # un échec remet le compte à zéro
    for _ in range(3):
        e = pm.suivre(e, True, 3, 3)
    assert e["etat"] == "dedans"
    e = pm.suivre(pm.suivre(e, False, 3, 3), True, 3, 3)
    assert e["etat"] == "dedans"                            # un échec isolé ne retire rien


# ── décision : priorité au maître ─────────────────────────────────────────────

def test_secours_maitre_sain_seul_publie(pm, tmp_path):
    c = conf(pm, tmp_path)
    assert pm.decider(c, {"gk2": {"etat": "dedans"}, "gk1": {"etat": "dedans"}}, [GK2])[0] == [GK2]
    # gk1 publié par erreur (round robin d'avant) : le maître sain le reprend seul.
    assert pm.decider(c, {"gk2": {"etat": "dedans"}, "gk1": {"etat": "dedans"}}, [GK1, GK2])[0] == [GK2]


def test_secours_maitre_en_panne_puis_retour(pm, tmp_path):
    c = conf(pm, tmp_path)
    voulu, raison = pm.decider(c, {"gk2": {"etat": "dehors"}, "gk1": {"etat": "dedans"}}, [GK2])
    assert voulu == [GK1] and "secours" in raison
    assert pm.decider(c, {"gk2": {"etat": "dedans"}, "gk1": {"etat": "dedans"}}, [GK1])[0] == [GK2]


def test_jamais_le_dernier(pm, tmp_path):
    c = conf(pm, tmp_path)
    voulu, raison = pm.decider(c, {"gk2": {"etat": "dehors"}, "gk1": {"etat": "dehors"}}, [GK2])
    assert voulu == [GK2] and "jamais" in raison
    t = conf(pm, tmp_path, mode="tourniquet")
    assert pm.decider(t, {"gk2": {"etat": "dehors"}, "gk1": {"etat": "dehors"}}, [GK1, GK2])[0] == [GK1, GK2]


def test_inconnu_ne_publie_jamais_un_nouveau(pm, tmp_path):
    t = conf(pm, tmp_path, mode="tourniquet")
    assert pm.decider(t, {"gk2": {"etat": "dedans"}, "gk1": {"etat": "inconnu"}}, [GK2])[0] == [GK2]
    assert pm.decider(t, {"gk2": {"etat": "dedans"}, "gk1": {"etat": "dedans"}}, [GK2])[0] == [GK1, GK2]


# ── bascule ───────────────────────────────────────────────────────────────────

def test_observation_n_ecrit_rien(pm, tmp_path):
    c = conf(pm, tmp_path)                                    # observation = true par défaut
    assert c["observation"] is True
    sante(pm, {"secubox.in": {"gk2": "dehors", "gk1": "dedans"}, "live.secubox.in": {"gk2": "dedans"}})
    j = Joker({"secubox.in": [GK2], "live.secubox.in": [GK2]})
    r = pm.bascule(c, joker=j, parc=PARC)
    assert j.ecrits == []
    assert r["noms"]["secubox.in"]["simule"] == [GK1]
    sims = [a for a in audits(tmp_path) if a["action"] == "bascule_simulee"]
    assert len(sims) == 1 and sims[0]["avant"] == [GK2] and sims[0]["apres"] == [GK1]
    pm.bascule(c, joker=j, parc=PARC)                         # même décision : pas un audit par minute
    assert len([a for a in audits(tmp_path) if a["action"] == "bascule_simulee"]) == 1


def test_bascule_reelle_auditee_avec_apex(pm, tmp_path):
    c = conf(pm, tmp_path, observation=False)
    sante(pm, {"secubox.in": {"gk2": "dehors", "gk1": "dedans"}, "live.secubox.in": {"gk2": "dedans"}})
    j = Joker({"secubox.in": [GK2], "live.secubox.in": [GK2]})
    r = pm.bascule(c, joker=j, parc=PARC)
    assert j.ecrits == [("secubox.in", GK1)]                 # apex : le nom de zone nu, tel quel
    assert r["noms"]["secubox.in"]["dernier_changement"]["apres"] == [GK1]
    assert r["noms"]["live.secubox.in"]["decision"] == "inchangé"
    a = [x for x in audits(tmp_path) if x["action"] == "bascule"]
    assert a[0]["resultat"] == "fait" and a[0]["avant"] == [GK2]


def test_ip_hors_parc_refusee(pm, tmp_path):
    c = conf(pm, tmp_path, observation=False)
    sante(pm, {"secubox.in": {"gk2": "dehors", "gk1": "dedans"}, "live.secubox.in": {}})
    j = Joker({"secubox.in": [GK2], "live.secubox.in": [GK2]})
    r = pm.bascule(c, joker=j, parc={GK2})                    # gk1 retiré du parc depuis
    assert j.ecrits == [] and "hors du parc" in r["noms"]["secubox.in"]["decision"]
    with pytest.raises(ValueError, match="hors du parc"):
        conf_parc = tmp_path / "x.toml"
        conf_parc.write_text(f'[partage]\n[[partage.noeuds]]\nnom = "gk9"\nip_publique = "93.184.216.34"\n')
        pm.lire_conf(str(conf_parc), parc=PARC)


def test_sante_vieille_ne_decide_rien(pm, tmp_path):
    c = conf(pm, tmp_path, observation=False)
    j = Joker({"secubox.in": [GK2], "live.secubox.in": [GK2]})
    r = pm.bascule(c, joker=j, parc=PARC)                     # aucune sante.json
    assert j.ecrits == [] and "rien" in r["noms"]["secubox.in"]["decision"]


# ── sonde : public décide, maillage qualifie ──────────────────────────────────

def test_sonde_public_et_maillage(pm, tmp_path):
    c = conf(pm, tmp_path, noms=["secubox.in"])
    vus = []

    def req(ip, nom):
        vus.append((ip, nom))
        if ip == GK1:
            raise TimeoutError("routeur fermé")
        return 200, PAGE

    for _ in range(3):
        s = pm.sonder(c, soi="gk2", req=req)
    g1, g2 = s["noms"]["secubox.in"]["gk1"], s["noms"]["secubox.in"]["gk2"]
    assert ("127.0.0.1", "secubox.in") in vus and (GK2, "secubox.in") not in vus   # soi : par la boucle locale
    assert ("10.10.0.8", "secubox.in") in vus
    assert g1["etat"] == "dehors" and g1["sante"] == "public non prouvé" and g1["maillage"]["ok"] is True
    assert g2["etat"] == "dedans" and g2["sante"] == "sain"
    assert {a["noeud"] for a in audits(tmp_path) if a["action"] == "sante"} == {"gk1", "gk2"}


def test_sonde_contenu_du_miroir_exige_pour_un_noeud(pm, tmp_path):
    c = conf(pm, tmp_path, noms=["secubox.in"], retour_apres=1, retrait_apres=1)
    d = os.path.join(pm.ETAT_DIR, "publie")
    os.makedirs(d)
    attendu = hashlib.sha256(PAGE).hexdigest()
    Path(d, "charge.json").write_text(json.dumps({"fichiers": {"wall/index.html": {"sha256": attendu}}}))
    autre = b"<html>autre</html>"
    s = pm.sonder(c, soi="gk2", req=lambda ip, nom: (200, autre))
    assert s["noms"]["secubox.in"]["gk1"]["public"]["motif"] == "contenu différent du miroir signé"
    assert s["noms"]["secubox.in"]["gk2"]["public"]["ok"] is True          # le maître est la source
    s = pm.sonder(c, soi="gk2", req=lambda ip, nom: (200, PAGE))
    assert s["noms"]["secubox.in"]["gk1"]["etat"] == "dedans"


def test_certificat_refuse(pm):
    def req(ip, nom):
        e = ssl.SSLCertVerificationError("x")
        e.verify_message = "hostname mismatch"
        raise e
    r = pm.sonder_un("1.2.3.4", "secubox.in", set(), False, req)
    assert r["ok"] is False and "certificat" in r["motif"]


def test_etat(pm, tmp_path):
    c = conf(pm, tmp_path, observation=False)
    sante(pm, {"secubox.in": {"gk2": "dehors", "gk1": "dedans"}, "live.secubox.in": {"gk2": "dedans"}})
    pm.bascule(c, joker=Joker({"secubox.in": [GK2], "live.secubox.in": [GK2]}), parc=PARC)
    e = pm.etat(c)
    assert e["noms"]["secubox.in"]["publiees"] == [GK1]
    assert e["noms"]["secubox.in"]["noeuds"]["gk2"]["etat"] == "dehors"
    assert e["noms"]["secubox.in"]["dernier_changement"]["avant"] == [GK2]


def test_conf_par_defaut_inactive(pm, tmp_path):
    c = pm.lire_conf(str(tmp_path / "absent.toml"), parc=PARC)
    assert c["actif"] is False and c["observation"] is True and c["mode"] == "secours"
    exemple = Path(__file__).resolve().parent.parent / "conf" / "sites-miroir.toml"
    c = pm.lire_conf(str(exemple), parc=PARC)
    assert c["actif"] is False and c["observation"] is True


def test_dechunker(pm):
    assert pm.dechunker(b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n") == b"hello world"


@pytest.mark.skipif(os.geteuid() == 0, reason="root lit tout")
def test_source_illisible_arrete_la_publication(sm, tmp_path):
    """gk2 15/12 : AppArmor refusait la cible du lien /srv/metablogizer, os.walk taisait l'erreur, wall partait vide."""
    racine = tmp_path / "wall"
    (racine / "sous").mkdir(parents=True)
    (racine / "index.html").write_text("x")
    os.chmod(racine / "sous", 0)
    try:
        with pytest.raises(ValueError, match="illisible"):
            sm.parcourir("wall", str(racine), [])
    finally:
        os.chmod(racine / "sous", 0o755)


def test_profil_apparmor_lit_la_cible_du_lien():
    p = (Path(__file__).resolve().parent.parent / "apparmor" / "secubox-sites-miroir").read_text()
    assert "/data/metablogizer/sites/wall/public/** r," in p and "/etc/secubox/hisper/hisper.toml r," in p


# ── relecture sécurité de la PR #4764 ─────────────────────────────────────────

RACINE = Path(__file__).resolve().parents[3]
UNITE = Path(__file__).resolve().parent.parent / "debian" / "secubox-sites-miroir-bascule.service"


def test_unite_bascule_durcie_et_exception_ecrite():
    u = UNITE.read_text()
    assert "SystemCallFilter=@system-service" in u and "ProtectProc=invisible" in u
    assert "CAP_FOWNER" not in u
    regles = (RACINE / ".claude" / "RULES-CODE.md").read_text()
    ligne = [x for x in regles.splitlines() if "secubox-sites-miroir-bascule.service" in x]
    assert ligne and "test_unite_bascule_durcie_et_exception_ecrite" in ligne[0]


def _sante_valide(pm):
    sante(pm, {"secubox.in": {"gk2": "dehors", "gk1": "dedans"}, "live.secubox.in": {"gk2": "dedans"}})
    return os.path.join(pm.ETAT_DIR, pm.SANTE)


def test_sante_lien_symbolique_refuse(pm, tmp_path):
    c = conf(pm, tmp_path, observation=False)
    vrai = _sante_valide(pm)
    os.rename(vrai, vrai + ".vrai")
    os.symlink(vrai + ".vrai", vrai)
    j = Joker({"secubox.in": [GK2], "live.secubox.in": [GK2]})
    r = pm.bascule(c, joker=j, parc=PARC)
    assert j.ecrits == [] and "rien" in r["noms"]["secubox.in"]["decision"]
    assert any(a["action"] == "sante_refusee" for a in audits(tmp_path))


@pytest.mark.parametrize("mode", [0o662, 0o646])
def test_sante_inscriptible_par_autrui_refusee(pm, tmp_path, mode):
    c = conf(pm, tmp_path, observation=False)
    os.chmod(_sante_valide(pm), mode)
    j = Joker({"secubox.in": [GK2], "live.secubox.in": [GK2]})
    pm.bascule(c, joker=j, parc=PARC)
    assert j.ecrits == []


def test_sante_d_un_autre_proprietaire_refusee(pm, tmp_path):
    c = conf(pm, tmp_path, observation=False)
    _sante_valide(pm)
    j = Joker({"secubox.in": [GK2], "live.secubox.in": [GK2]})
    pm.bascule(c, joker=j, parc=PARC, uid_service=os.getuid() + 1)
    assert j.ecrits == []
    pm.bascule(c, joker=j, parc=PARC, uid_service=os.getuid())
    assert j.ecrits == [("secubox.in", GK1)]


def test_variables_de_chemin_ignorees_en_root(monkeypatch, tmp_path):
    monkeypatch.setenv("SECUBOX_SITES_MIROIR_ETAT", str(tmp_path))
    monkeypatch.setenv("SECUBOX_AUDIT_LOG", str(tmp_path / "a.log"))
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    loader = importlib.machinery.SourceFileLoader("smp_root", str(SCRIPT))
    spec = importlib.util.spec_from_loader("smp_root", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    assert mod.ETAT_DIR == "/var/lib/secubox-sites-miroir" and mod.AUDIT_LOG == "/var/log/secubox/audit.log"


def test_exemple_sans_ip_reelle():
    t = (Path(__file__).resolve().parent.parent / "conf" / "sites-miroir.toml").read_text()
    assert GK1 not in t and GK2 not in t and "192.0.2." in t
