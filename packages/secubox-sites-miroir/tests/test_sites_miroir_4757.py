# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4757 — miroir signé des sites du maître : signature, empreintes, chemins, liens, bascule atomique, retour arrière."""
from __future__ import annotations

import base64
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ICI = Path(__file__).resolve().parent.parent
SCRIPT = ICI / "sbin" / "secubox-sites-miroir"


@pytest.fixture
def sm(tmp_path, monkeypatch):
    monkeypatch.setenv("SECUBOX_SITES_MIROIR_ETAT", str(tmp_path / "etat"))
    monkeypatch.setenv("SECUBOX_AUDIT_LOG", str(tmp_path / "audit.log"))
    monkeypatch.setenv("SECUBOX_SITES_MIROIR_CONF", str(tmp_path / "absent.toml"))
    monkeypatch.setenv("SECUBOX_SITES_MIROIR_JOURNAL", str(tmp_path / "acces.log"))
    (tmp_path / "audit.log").write_text("")
    loader = importlib.machinery.SourceFileLoader("sites_miroir", str(SCRIPT))
    spec = importlib.util.spec_from_loader("sites_miroir", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    os.makedirs(mod.ETAT_DIR)
    return mod


def _sources(tmp_path: Path, texte: str = "v1") -> dict:
    racines = {}
    for site in ("noeud", "live", "wall"):
        d = tmp_path / "src" / site
        (d / "sous").mkdir(parents=True, exist_ok=True)
        (d / "index.html").write_text(f"<p>{site} {texte}</p>")
        (d / "sous" / "a.js").write_text(f"// {site} {texte}")
        racines[site] = str(d)
    return racines


def _conf(sm, tmp_path, racines):
    c = sm.lire_conf()
    c["maitre"].update(racines)
    c["maitre"]["live_etat"] = ""
    return c


def _cle():
    k = Ed25519PrivateKey.generate()
    pub = k.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    return k, pub


class Maitre:
    """Le maître publie dans son propre état ; le nœud tire par une fonction qui lit ces fichiers (pas de réseau)."""

    def __init__(self, sm, tmp_path):
        self.sm, self.dir = sm, Path(sm.ETAT_DIR) / "publie"
        self.altere = {}

    def charger(self, url, maxi):
        nom = url.rsplit("/", 1)[1]
        if nom in self.altere:
            return self.altere[nom]
        p = self.dir / ("manifeste.json" if nom == "manifeste.json" else f"objets/{nom}")
        return p.read_bytes()[: maxi + 1]


def _publier_puis_noeud(sm, tmp_path, monkeypatch, texte="v1", cle=None):
    """Publie côté maître dans <tmp>/maitre, puis repointe l'état vers <tmp>/noeud pour le tirage."""
    cle = cle or _cle()
    racines = _sources(tmp_path, texte)
    monkeypatch.setattr(sm, "ETAT_DIR", str(tmp_path / "maitre"))
    os.makedirs(sm.ETAT_DIR, exist_ok=True)
    r = sm.publier(_conf(sm, tmp_path, racines), cle=cle[0])
    m = Maitre(sm, tmp_path)
    monkeypatch.setattr(sm, "ETAT_DIR", str(tmp_path / "noeud"))
    os.makedirs(sm.ETAT_DIR, exist_ok=True)
    return r, m, cle


def _audit(tmp_path):
    return [json.loads(x) for x in (tmp_path / "audit.log").read_text().splitlines() if x]


def test_publication_tirage_et_bascule(sm, tmp_path, monkeypatch):
    r, m, (k, pub) = _publier_puis_noeud(sm, tmp_path, monkeypatch)
    assert r["publie"] and r["fichiers"] == 6
    res = sm.tirer(sm.lire_conf(), charger=m.charger, pub_pem=pub)
    assert res["tire"], res
    courant = Path(sm.ETAT_DIR) / "courant"
    assert courant.is_symlink()
    assert (courant / "wall" / "index.html").read_text() == "<p>wall v1</p>"
    assert (courant / "noeud" / "sous" / "a.js").read_text() == "// noeud v1"
    assert any(a["action"] == "bascule" and a["resultat"] == "fait" for a in _audit(tmp_path))
    # Second tirage, même série : rien ne change.
    assert sm.tirer(sm.lire_conf(), charger=m.charger, pub_pem=pub)["motif"] == "à jour"


def test_signature_invalide_refusee(sm, tmp_path, monkeypatch):
    _r, m, _cle_maitre = _publier_puis_noeud(sm, tmp_path, monkeypatch)
    _autre, pub_autre = _cle()
    res = sm.tirer(sm.lire_conf(), charger=m.charger, pub_pem=pub_autre)
    assert not res["tire"] and "signature invalide" in res["motif"]
    assert not (Path(sm.ETAT_DIR) / "courant").exists()
    assert any(a["action"] == "tirer" and a["resultat"] == "refus" for a in _audit(tmp_path))


def test_charge_alteree_signature_invalide(sm, tmp_path, monkeypatch):
    _r, m, (_k, pub) = _publier_puis_noeud(sm, tmp_path, monkeypatch)
    p = json.loads((m.dir / "manifeste.json").read_bytes())
    c = json.loads(base64.b64decode(p["charge"]))
    c["serie"] += 1
    p["charge"] = base64.b64encode(json.dumps(c).encode()).decode()
    m.altere["manifeste.json"] = json.dumps(p).encode()
    res = sm.tirer(sm.lire_conf(), charger=m.charger, pub_pem=pub)
    assert not res["tire"] and "signature invalide" in res["motif"]


def test_empreinte_fausse_refusee(sm, tmp_path, monkeypatch):
    _r, m, (_k, pub) = _publier_puis_noeud(sm, tmp_path, monkeypatch)
    charge = json.loads((m.dir / "charge.json").read_text())
    emp = charge["fichiers"]["wall/index.html"]["sha256"]
    vrai = (m.dir / "objets" / emp).read_bytes()
    m.altere[emp] = vrai.replace(b"v1", b"XX")         # même taille, contenu différent
    res = sm.tirer(sm.lire_conf(), charger=m.charger, pub_pem=pub)
    assert not res["tire"] and "empreinte fausse" in res["motif"]
    assert not (Path(sm.ETAT_DIR) / "courant").exists()
    assert not list((Path(sm.ETAT_DIR) / "objets").glob(emp))


def _manifeste_signe(sm, k, fichiers, serie=10):
    return sm.signer(k, {"version": 1, "serie": serie, "emis": "x", "maitre": "gk2", "fichiers": fichiers})


@pytest.mark.parametrize("chemin", [
    "/etc/passwd", "wall/../../etc/passwd", "wall/./a", "..", "wall/..", "autre/index.html", "wall",
    "wall//a", "wall\\..\\x", "wall/.git/config", "noeud/a\x00b",
])
def test_traversee_de_chemin_refusee(sm, tmp_path, chemin):
    k, pub = _cle()
    emp = "0" * 64
    donnees = _manifeste_signe(sm, k, {chemin: {"sha256": emp, "taille": 1}})
    with pytest.raises(sm.Refus, match="chemin refusé"):
        sm.verifier_manifeste(donnees, pub)


def test_fichier_et_dossier_a_la_fois_refuse(sm):
    k, pub = _cle()
    f = {"sha256": "0" * 64, "taille": 1}
    with pytest.raises(sm.Refus, match="fichier et dossier"):
        sm.verifier_manifeste(_manifeste_signe(sm, k, {"wall/a": f, "wall/a/b": f}), pub)


def test_lien_symbolique_jamais_publie_ni_suivi(sm, tmp_path, monkeypatch):
    racines = _sources(tmp_path)
    secret = tmp_path / "secret.txt"
    secret.write_text("NE PAS PUBLIER")
    os.symlink(secret, Path(racines["wall"]) / "lien.html")
    os.symlink(tmp_path, Path(racines["wall"]) / "dossier-lien")
    monkeypatch.setattr(sm, "ETAT_DIR", str(tmp_path / "maitre"))
    os.makedirs(sm.ETAT_DIR)
    k, _pub = _cle()
    r = sm.publier(_conf(sm, tmp_path, racines), cle=k)
    charge = json.loads((Path(sm.ETAT_DIR) / "publie" / "charge.json").read_text())
    assert "wall/lien.html" not in charge["fichiers"] and r["ignores"] >= 2
    assert not any(k.startswith("wall/dossier-lien") for k in charge["fichiers"])


def test_lien_pose_dans_la_version_n_est_pas_suivi(sm, tmp_path, monkeypatch):
    """Un lien qui apparaîtrait dans le dossier en construction n'est jamais suivi (O_NOFOLLOW / O_EXCL)."""
    obj = tmp_path / "o"
    obj.write_text("x")
    cible = tmp_path / "victime"
    cible.mkdir()
    racine = tmp_path / "v"
    racine.mkdir()
    os.symlink(cible, racine / "wall")
    fd = os.open(racine, os.O_RDONLY | os.O_DIRECTORY)
    try:
        with pytest.raises(OSError):
            sm._ecrire_dans(fd, "wall/index.html", str(obj))
    finally:
        os.close(fd)
    assert not list(cible.iterdir())


def test_serie_plus_ancienne_refusee(sm, tmp_path, monkeypatch):
    _r, m, (k, pub) = _publier_puis_noeud(sm, tmp_path, monkeypatch)
    assert sm.tirer(sm.lire_conf(), charger=m.charger, pub_pem=pub)["tire"]
    charge = json.loads((m.dir / "charge.json").read_text())
    charge["serie"] -= 5
    m.altere["manifeste.json"] = sm.signer(k, charge)
    res = sm.tirer(sm.lire_conf(), charger=m.charger, pub_pem=pub)
    assert not res["tire"] and "plus ancienne" in res["motif"]


def test_bascule_atomique_trois_versions_et_retour_arriere(sm, tmp_path, monkeypatch):
    k, pub = _cle()
    racines = _sources(tmp_path, "v0")
    for i in range(1, 5):
        for site in racines:
            (Path(racines[site]) / "index.html").write_text(f"<p>{site} v{i}</p>")
        monkeypatch.setattr(sm, "ETAT_DIR", str(tmp_path / "maitre"))
        os.makedirs(sm.ETAT_DIR, exist_ok=True)
        assert sm.publier(_conf(sm, tmp_path, racines), cle=k)["publie"]
        m = Maitre(sm, tmp_path)
        monkeypatch.setattr(sm, "ETAT_DIR", str(tmp_path / "noeud"))
        os.makedirs(sm.ETAT_DIR, exist_ok=True)
        assert sm.tirer(sm.lire_conf(), charger=m.charger, pub_pem=pub)["tire"]
        # Le lien `courant` est toujours un lien valide vers une version complète.
        assert (Path(sm.ETAT_DIR) / "courant" / "wall" / "index.html").read_text() == f"<p>wall v{i}</p>"
    assert len(sm.versions()) == 3                      # courante + 2 précédentes
    courant = Path(sm.ETAT_DIR) / "courant"
    assert sm.revenir() == 0
    assert (courant / "wall" / "index.html").read_text() == "<p>wall v3</p>"
    assert sm.lire_etat()["suspendu"] is True
    # Suspendu : un tirage ne repart pas vers la v4.
    assert sm.tirer(sm.lire_conf(), charger=m.charger, pub_pem=pub)["motif"] == "suspendu"
    assert sm.revenir() == 0
    assert (courant / "wall" / "index.html").read_text() == "<p>wall v2</p>"
    assert sm.revenir() == 2                            # plus rien de gardé avant
    assert sm.reprendre() == 0
    res = sm.tirer(sm.lire_conf(), charger=m.charger, pub_pem=pub)
    assert res["tire"] and (courant / "wall" / "index.html").read_text() == "<p>wall v4</p>"
    actions = [a["action"] for a in _audit(tmp_path)]
    assert actions.count("revenir") == 3 and "reprendre" in actions


def test_echec_en_construction_ne_touche_pas_la_version_servie(sm, tmp_path, monkeypatch):
    _r, m, (k, pub) = _publier_puis_noeud(sm, tmp_path, monkeypatch)
    assert sm.tirer(sm.lire_conf(), charger=m.charger, pub_pem=pub)["tire"]
    avant = os.readlink(Path(sm.ETAT_DIR) / "courant")
    charge = json.loads((m.dir / "charge.json").read_text())
    charge["serie"] += 1
    charge["fichiers"]["wall/neuf.html"] = {"sha256": "a" * 64, "taille": 3}
    m.altere["manifeste.json"] = sm.signer(k, charge)
    m.altere["a" * 64] = b"abc"                          # sha256 faux
    assert not sm.tirer(sm.lire_conf(), charger=m.charger, pub_pem=pub)["tire"]
    assert os.readlink(Path(sm.ETAT_DIR) / "courant") == avant
    assert not [p for p in (Path(sm.ETAT_DIR) / "versions").iterdir() if p.name.startswith(".")]


@pytest.mark.parametrize("source", [
    "http://gk2.secubox.in:8799/x", "http://82.67.100.75/x", "file:///etc/passwd", "http://10.10.0.1:8799/x?a=b",
])
def test_source_hors_maillage_refusee(sm, source):
    import ipaddress
    with pytest.raises(ValueError):
        sm.verifier_source(source, ipaddress.ip_network("10.10.0.0/24"))


def test_stats_par_jour_et_par_nom(sm, tmp_path):
    j = tmp_path / "acces.log"
    j.write_text("2026-12-15T10:00:00+01:00 gk1.secubox.in 200\n2026-12-15T11:00:00+01:00 gk1.secubox.in 404\n"
                 "2026-12-16T00:00:01+01:00 secubox.in 200\n")
    c = sm.stats([str(j)])
    assert c["jours"]["2026-12-15"]["gk1.secubox.in"] == 2
    with j.open("a") as f:
        f.write("2026-12-16T00:00:02+01:00 secubox.in 200\n")
    c = sm.stats([str(j)])                              # reprise à la position : pas de double compte
    assert c["jours"]["2026-12-15"]["gk1.secubox.in"] == 2 and c["jours"]["2026-12-16"]["secubox.in"] == 2


def test_vhost_rendu_sans_bypass_et_noms_partages_optionnels(sm):
    v = sm.rendre_vhost("gk1.secubox.in", False)
    assert "listen 9080;" in v and "server_name gk1.secubox.in;" in v and "secubox.in;" not in v.replace(
        "gk1.secubox.in;", "")
    assert "proxy_pass" not in v and "listen 443" not in v
    v2 = sm.rendre_vhost("gk1.secubox.in", True)
    assert "server_name live.secubox.in;" in v2 and "server_name secubox.in;" in v2


def test_role_vide_par_defaut_rien_n_est_fait(sm, capsys):
    assert sm.lire_conf()["role"] == ""
    assert sm.main(["x", "cycle"]) == 0


def test_profil_apparmor_audit_en_w():
    p = (ICI / "apparmor" / "secubox-sites-miroir").read_text()
    assert "/var/log/secubox/audit.log w," in p and "deny /etc/secubox/secrets/** rwklx," in p
