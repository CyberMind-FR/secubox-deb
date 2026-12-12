# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Lot B (vivarium → DeviceLab) — pont pur-Python : construire la demande DeviceLab depuis un passage armé, et lire
l'URL de loader RÉELLE (non masquée) pour le seul chemin gk6 (sas_banc/pont_devicelab.py)."""
from sas_banc import devices, pont_devicelab

PASSAGE = "20261211120000-0123abcd"


def _charge(statut="tiree"):
    return [{"nom": "Mozi.m", "statut": statut, "port": 80, "sha256": "a" * 64, "taille": 42}]


def _rapport(exploit_id=None, charge=True, **extra):
    r = {"id": PASSAGE, "secondes_charges": _charge() if charge else []}
    if exploit_id is not None:
        r["analyse"] = {"format": "secubox-sas-banc/analyse/1",
                        "exploits": [{"id": exploit_id, "nature": "exploit", "flux": 3}]}
    r.update(extra)
    return r


def test_demande_generique_sans_famille():
    # Famille inconnue (aucun exploit nommé) + une charge collectée → device générique, mode émulé, acteur vivarium.
    d = pont_devicelab.demande_pour(_rapport(exploit_id=None), modeles_presents=["generique"],
                                    table=devices.charger(), session=PASSAGE)
    assert d is not None
    assert d["modele"] == "generique"
    assert d["mode"] == "emule"
    assert d["acteur"] == "vivarium"
    assert d["passage"] == PASSAGE
    assert d["session"] == PASSAGE
    # La demande-file ne porte JAMAIS l'URL réelle du loader (elle part sur le chemin gk6, root-only).
    assert all("http" not in str(v) for v in d.values())


def test_demande_generique_meme_si_exploit_inconnu_de_la_table():
    # Un exploit nommé mais absent de la table (ou son modèle fidèle non présent) reste générique.
    d = pont_devicelab.demande_pour(_rapport(exploit_id="upnp-soap-wanipconn"), modeles_presents=["generique"],
                                    table=devices.charger(), session=PASSAGE)
    assert d["modele"] == "generique"  # routeur-upnp-realtek absent de modeles_presents


def test_demande_fidele_si_modele_present():
    d = pont_devicelab.demande_pour(_rapport(exploit_id="upnp-soap-wanipconn"),
                                    modeles_presents=["routeur-upnp-realtek", "generique"],
                                    table=devices.charger(), session=PASSAGE)
    assert d["modele"] == "routeur-upnp-realtek"


def test_pas_de_charge_rend_none():
    assert pont_devicelab.demande_pour(_rapport(charge=False), modeles_presents=["generique"],
                                       table=devices.charger(), session=PASSAGE) is None
    # Une seconde charge demandée mais non collectée (statut != tiree) ne détone pas non plus.
    r = {"id": PASSAGE, "secondes_charges": _charge(statut="refus_ou_vide")}
    assert pont_devicelab.demande_pour(r, modeles_presents=["generique"], table=devices.charger(),
                                       session=PASSAGE) is None


def test_passage_invalide_rend_none():
    r = _rapport(exploit_id=None)
    r["id"] = "pas-un-ident"
    assert pont_devicelab.demande_pour(r, modeles_presents=["generique"], table=devices.charger(),
                                       session=PASSAGE) is None


def test_catalogue_format_valide():
    # Le champ catalogue (requis par le mode émulé de DeviceLab) est au format famille/empreinte, deux jetons.
    d = pont_devicelab.demande_pour(_rapport(exploit_id="dasan-gpon-diag-form"), modeles_presents=["generique"],
                                    table=devices.charger(), session=PASSAGE)
    parts = d["catalogue"].split("/")
    assert len(parts) == 2 and all(pont_devicelab.NOM.fullmatch(p) for p in parts)


def test_loader_reel_jamais_masque_mais_absent_si_malforme():
    # URL correcte (hôte réel NON masqué) reconstruite depuis relais_autorise (#4657) ; hôte réel conservé tel quel.
    r = _rapport(exploit_id=None, relais_autorise=[
        {"schema": "http", "hote": "203.0.113.5", "port": 8088, "nom": "Mozi.m", "chemin": "/Mozi.m"}])
    assert pont_devicelab.loader_reel(r) == "http://203.0.113.5:8088/Mozi.m"
    # Entrée malformée (hôte vide, port hors bornes, chemin absent) → None, aucune URL devinée.
    for mauvaise in ([{"schema": "http", "hote": "", "port": 80, "nom": "x", "chemin": "/x"}],
                     [{"schema": "http", "hote": "h", "port": 0, "nom": "x", "chemin": "/x"}],
                     [{"schema": "gopher", "hote": "h", "port": 80, "nom": "x", "chemin": "/x"}],
                     [{"schema": "http", "hote": "h", "port": 80, "nom": "x"}],
                     []):
        assert pont_devicelab.loader_reel(_rapport(exploit_id=None, relais_autorise=mauvaise)) is None
    # Aucun champ relais_autorise du tout → None.
    assert pont_devicelab.loader_reel(_rapport(exploit_id=None)) is None
