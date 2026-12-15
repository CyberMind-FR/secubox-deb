# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Listes de diffusion mlmmj (#4719) : validation, construction des commandes, gardes de l'API.

Aucun conteneur, aucun mailctl : subprocess est remplacé partout.
"""
import importlib.util
import json
import os
import pathlib
import shutil
import subprocess
import sys

import pytest
from fastapi.testclient import TestClient

RACINE = pathlib.Path(__file__).parents[2]
sys.path.insert(0, str(RACINE))

spec = importlib.util.spec_from_file_location("listes_ctl", RACINE / "lib" / "mail" / "listes.py")
L = importlib.util.module_from_spec(spec)
spec.loader.exec_module(L)

from api.main import app  # noqa: E402
from api.routers import listes as R  # noqa: E402

CONF = {"container": "mail", "lxc_path": "/data/lxc", "data_path": "/nulle/part"}


# ─── Validation ──────────────────────────────────────────────────────────────
@pytest.mark.parametrize("nom", ["info", "a1", "atelier-couture", "x" * 31, "0liste"])
def test_noms_valides(nom):
    assert L.nom_valide(nom) == nom
    assert R.RE_NOM.fullmatch(nom)


@pytest.mark.parametrize("nom", ["", "a", "-info", "Info", "x" * 32, "in fo", "../etc", "info;rm", "info\n",
                                 "é", "info.", "info_", None])
def test_noms_refuses(nom):
    with pytest.raises(L.Refus):
        L.nom_valide(nom)
    assert not (isinstance(nom, str) and R.RE_NOM.fullmatch(nom))


@pytest.mark.parametrize("adr", ["a@b", "a b@c.fr", "a@c..fr", "a@-c.fr", "x\n@c.fr", "a..b@c.fr", "@c.fr"])
def test_adresses_refusees(adr):
    with pytest.raises(L.Refus):
        L.adresse_valide(adr)


def test_adresse_mise_en_minuscules():
    assert L.adresse_valide("Alice@Exemple.FR") == "alice@exemple.fr"


def test_type_et_ligne_simple():
    assert L.type_valide("annonces") == "annonces"
    with pytest.raises(L.Refus):
        L.type_valide("autre")
    with pytest.raises(L.Refus):
        L.ligne_simple("a\r\nBcc: x@y.fr", 200, "objet")


# ─── Construction des commandes ──────────────────────────────────────────────
def test_script_conteneur_valeurs_en_parametres():
    argv = L.script_conteneur(CONF, 'cat "$1"', "/var/spool/mlmmj/info; rm -rf /")
    assert argv[:7] == ["lxc-attach", "-P", "/data/lxc", "-n", "mail", "--", "sh"]
    assert argv[7] == "-c" and argv[8] == 'cat "$1"' and argv[9] == "sh"
    assert argv[10] == "/var/spool/mlmmj/info; rm -rf /"     # jamais interpolé dans le script


def test_rep_refuse_traversee():
    with pytest.raises(L.Refus):
        L.rep("../../etc")


class Faux:
    """Remplace subprocess.run et note chaque commande."""

    def __init__(self, sorties=None):
        self.appels, self.sorties = [], sorties or {}

    def __call__(self, cmd, input=None, capture_output=True, timeout=None, text=True):
        self.appels.append((cmd, input))
        cle = next((k for k in self.sorties if k in " ".join(map(str, cmd))), None)
        code, out = self.sorties.get(cle, (0, ""))
        if not text:
            out = out.encode() if isinstance(out, str) else out
        return subprocess.CompletedProcess(cmd, code, out, "" if text else b"")


INVENTAIRE = ("L\tinfo\tinfo@secubox.in\tannonces\t1\t0\t12\t2\t1\t1765790000\n"
              "H\tinfo\t%s\nI\t1\n")


def test_analyser_inventaire():
    import datetime
    j = datetime.date.today().isoformat()
    inv = L.analyser_inventaire(INVENTAIRE % j)
    assert inv["installe"] is True
    li = inv["listes"][0]
    assert li["nom"] == "info" and li["type"] == "annonces" and li["public"] is True
    assert li["abonnes"] == 12 and li["en_attente"] == 2 and li["envois_14j"][-1] == 1


def test_ajout_abonnes_un_seul_attach_audit_par_adresse(monkeypatch, tmp_path):
    import datetime
    faux = Faux({"/var/spool/mlmmj/*/": (0, INVENTAIRE % datetime.date.today().isoformat()),
                 "mlmmj-sub": (0, "OK bob@exemple.fr\nKO zoe@exemple.fr\n")})
    monkeypatch.setattr(L.subprocess, "run", faux)
    monkeypatch.setattr(L, "AUDIT_LOG", str(tmp_path / "audit.log"))
    r = L.ajouter_abonnes(CONF, "info", ["Bob@Exemple.fr", "bob@exemple.fr", "zoe@exemple.fr", "max@exemple.fr"])
    assert r["ajoutes"] == 1 and sorted(r["echecs"]) == ["max@exemple.fr", "zoe@exemple.fr"]
    appels = [(c, e) for c, e in faux.appels if "mlmmj-sub" in " ".join(c)]
    assert len(appels) == 1                                      # un seul lxc-attach pour le lot
    cmd, entree = appels[0]
    assert cmd[-2:] == ["/var/spool/mlmmj/info", "0"]
    assert entree == "bob@exemple.fr\nmax@exemple.fr\nzoe@exemple.fr\n"   # adresses par stdin, jamais en argv
    lignes = [json.loads(x) for x in (tmp_path / "audit.log").read_text().splitlines()]
    assert {(x["action"], x["adresse"]) for x in lignes} == {
        ("liste_abonne_ajoute", "bob@exemple.fr"), ("liste_abonne_echec", "zoe@exemple.fr"),
        ("liste_abonne_echec", "max@exemple.fr")}


def test_entetes_debarrasses_du_separateur():
    assert "tr -d '\\001'" in L.SCRIPT_FILE and "tr -d '\\001'" in L.SCRIPT_ARCHIVES


def test_annonces_moderee_d_office(monkeypatch, tmp_path):
    faux = Faux({"postconf": (0, "secubox.in\n")})
    monkeypatch.setattr(L.subprocess, "run", faux)
    monkeypatch.setattr(L, "AUDIT_LOG", str(tmp_path / "audit.log"))
    L.creer(CONF, "info", "secubox.in", "annonces", "gk2@secubox.in")
    poses = [c[-1] for c, e in faux.appels if "cat >" in " ".join(c)]
    retires = [c[-1] for c in (c for c, _ in faux.appels) if "rm -f" in " ".join(c) and "control" in " ".join(c)]
    assert "modonlypost" in poses and "moderated" in poses and "moderated" not in retires


def test_annonce_envoi_direct_mlmmj_send(monkeypatch, tmp_path):
    monkeypatch.setattr(L, "AUDIT_LOG", str(tmp_path / "audit.log"))
    monkeypatch.setattr(L, "details", lambda conf, nom: {
        "adresse": "info@secubox.in", "proprietaires": ["gk2@secubox.in"], "moderateurs": ["gk2@secubox.in"],
        "prefixe": "[info]", "pied": "Se désabonner : info+unsubscribe@secubox.in", "abonnes": 3})
    faux = Faux()
    monkeypatch.setattr(L.subprocess, "run", faux)
    L.annonce(CONF, "info", "Nouveautés", "Bonjour")
    (cmd, entree), = faux.appels
    assert "mlmmj-send" in cmd[8] and "sendmail" not in " ".join(cmd) and cmd[-1] == "/var/spool/mlmmj/info"
    assert b"Subject: [info] " in entree and b"Se d" in entree and b"\r\n" not in entree


def _bac_a_sable(tmp_path, check_ok):
    pf = tmp_path / "pf"
    pf.mkdir()
    binaires = tmp_path / "bin"
    binaires.mkdir()
    (binaires / "postmap").write_text("#!/bin/sh\nexit 0\n")
    (binaires / "postfix").write_text("#!/bin/sh\n[ \"$1\" = check ] && exit %d; exit 0\n" % (0 if check_ok else 1))
    for f in binaires.iterdir():
        f.chmod(0o755)
    (pf / "v").write_text("old@x.fr old@localhost.mlmmj\n")
    (pf / "t").write_text("old@localhost.mlmmj mlmmj:old\n")
    script = L.SCRIPT_TABLES.replace("/etc/postfix/", f"{pf}/").replace("/run/lock/", f"{tmp_path}/")
    env = dict(os.environ, PATH=f"{binaires}:{os.environ['PATH']}")
    r = subprocess.run(["bash", "-c", script, "bash", "ajouter", "info", "info@x.fr", str(pf / "v"), str(pf / "t")],
                       capture_output=True, text=True, env=env, timeout=30)
    return r, pf


@pytest.mark.skipif(not shutil.which("flock"), reason="flock absent")
def test_tables_retour_arriere_si_postfix_check_refuse(tmp_path):
    r, pf = _bac_a_sable(tmp_path, check_ok=False)
    assert r.returncode == 1 and "restaurées" in r.stderr
    assert (pf / "v").read_text() == "old@x.fr old@localhost.mlmmj\n"
    assert (pf / "t").read_text() == "old@localhost.mlmmj mlmmj:old\n"
    assert sorted(p.name for p in pf.iterdir()) == ["t", "v"]       # ni sauvegarde ni .tmp oubliés


@pytest.mark.skipif(not shutil.which("flock"), reason="flock absent")
def test_tables_ajout_si_postfix_accepte(tmp_path):
    r, pf = _bac_a_sable(tmp_path, check_ok=True)
    assert r.returncode == 0, r.stderr
    assert "info@x.fr info@localhost.mlmmj" in (pf / "v").read_text()
    assert "info@localhost.mlmmj mlmmj:info" in (pf / "t").read_text()


def test_ecritures_postfix_sous_verrou_et_trap():
    for script in (L.SCRIPT_INIT, L.SCRIPT_TABLES):
        assert "flock -w" in script and "trap retour ERR" in script and "set -eE" in script
        assert "|| retour" not in script
    assert L.script_conteneur(CONF, L.SCRIPT_TABLES)[6] == "bash"


def test_demande_publique_double_confirmation(monkeypatch, tmp_path):
    import datetime
    faux = Faux({"/var/spool/mlmmj/*/": (0, INVENTAIRE % datetime.date.today().isoformat())})
    monkeypatch.setattr(L.subprocess, "run", faux)
    monkeypatch.setattr(L, "AUDIT_LOG", str(tmp_path / "audit.log"))
    L.demande_publique(CONF, "info", "a@b.fr", "desabonnement")
    cmd = [c for c, _ in faux.appels if "/usr/bin/mlmmj-unsub" in c][0]
    assert cmd[-5:] == ["-L", "/var/spool/mlmmj/info", "-a", "a@b.fr", "-C"]
    assert "a@b.fr" not in (tmp_path / "audit.log").read_text()     # aucune adresse publique dans l'audit


def test_creer_refuse_domaine_non_servi(monkeypatch):
    monkeypatch.setattr(L.subprocess, "run", Faux({"postconf": (0, "secubox.in\ngk2.secubox.in\n")}))
    with pytest.raises(L.Refus):
        L.creer(CONF, "info", "ailleurs.fr", "annonces", "gk2@secubox.in")


def test_creer_branche_tables_postfix(monkeypatch, tmp_path):
    faux = Faux({"postconf": (0, "secubox.in\n")})
    monkeypatch.setattr(L.subprocess, "run", faux)
    monkeypatch.setattr(L, "AUDIT_LOG", str(tmp_path / "audit.log"))
    L.creer(CONF, "info", "secubox.in", "discussion", "gk2@secubox.in", moderee=True)
    tables = [c for c, _ in faux.appels if L.TABLE_TRANSPORT in c]
    assert tables and tables[-1][-5:] == ["ajouter", "info", "info@secubox.in", L.TABLE_VIRTUAL, L.TABLE_TRANSPORT]
    ecrits = [c[-1] for c, _ in faux.appels if "cat >" in " ".join(c)]
    assert {"subonlypost", "modnonsubposts", "moderated", "x-secubox-type"} <= set(ecrits)


def test_script_init_sauvegarde_check_et_retour():
    s = L.SCRIPT_INIT
    assert "cp -p /etc/postfix/main.cf /etc/postfix/master.cf" in s
    assert "\npostfix check\n" in s and "trap retour ERR" in s and "mlmmj_destination_recipient_limit=1" in s
    assert L.SERVICE_MASTER.endswith("argv=/usr/bin/mlmmj-receive -F -L /var/spool/mlmmj/$nexthop")
    assert "flags=ORhu user=mlmmj" in L.SERVICE_MASTER


def test_principal_usage_refus():
    with pytest.raises(L.Refus):
        L.principal(["inconnu"], conf=CONF)


# ─── API : gardes et délégation ──────────────────────────────────────────────
client = TestClient(app)

ROUTES_GARDEES = [
    ("GET", "/listes/info"), ("GET", "/listes/info/abonnes"),
    ("GET", "/listes/info/moderation"), ("GET", "/listes/info/archives"), ("GET", "/listes/info/archives/3"),
    ("POST", "/listes/init"), ("POST", "/listes/creer"), ("POST", "/listes/info/supprimer"),
    ("POST", "/listes/info/abonnes/ajouter"), ("POST", "/listes/info/abonnes/retirer"),
    ("POST", "/listes/info/moderateurs"), ("POST", "/listes/info/moderation/abc/accepter"),
    ("POST", "/listes/info/annonce"), ("POST", "/listes/info/reglages"),
]


@pytest.mark.parametrize("methode,chemin", ROUTES_GARDEES)
def test_routes_gardees_sans_jeton(methode, chemin, monkeypatch):
    # Un autre module de test pose des surcharges globales à l'import : on les retire le temps du test.
    monkeypatch.setattr(app, "dependency_overrides", {})
    monkeypatch.setattr(R.subprocess, "run", lambda *a, **k: pytest.fail("ctl appelé sans jeton"))
    r = client.request(methode, chemin, json={})
    assert r.status_code in (401, 403), (methode, chemin, r.status_code)


def test_lectures_anonymes_limitees_a_l_inventaire():
    src = (RACINE / "api" / "routers" / "listes.py").read_text()
    lecture = [li for li in src.splitlines() if "require_lecture)" in li and li.startswith("@router.")]
    assert lecture == ['@router.get("", dependencies=[Depends(require_lecture)])',
                       '@router.get("/domaines", dependencies=[Depends(require_lecture)])']


def test_gardes_declarees_dans_le_code():
    src = (RACINE / "api" / "routers" / "listes.py").read_text()
    for ligne in src.splitlines():
        if ligne.startswith("@router.") and "/public/" not in ligne:
            assert "Depends(require_jwt)" in ligne or "Depends(require_lecture)" in ligne, ligne
        if ligne.startswith("@router.post") and "/public/" not in ligne:
            assert "require_jwt" in ligne, ligne


@pytest.fixture
def admin():
    from secubox_core.auth import require_jwt, require_lecture
    avant = dict(app.dependency_overrides)
    app.dependency_overrides[require_jwt] = lambda: {"sub": "test"}
    app.dependency_overrides[require_lecture] = lambda: {"sub": "test"}
    yield
    app.dependency_overrides.clear()
    app.dependency_overrides.update(avant)


def test_creer_delegue_au_ctl(admin, monkeypatch):
    vus = []

    def faux(argv, input=None, capture_output=True, text=True, timeout=None):
        vus.append(argv)
        return subprocess.CompletedProcess(argv, 0, '{"success": true}', "")
    monkeypatch.setattr(R.subprocess, "run", faux)
    r = client.post("/listes/creer", json={"nom": "info", "domaine": "secubox.in", "type": "annonces",
                                           "proprietaire": "gk2@secubox.in", "public": True})
    assert r.status_code == 200
    assert vus == [["/usr/sbin/mailctl", "listes", "create", "info", "secubox.in", "annonces", "gk2@secubox.in",
                    "--public"]]


def test_nom_invalide_422_sans_ctl(admin, monkeypatch):
    monkeypatch.setattr(R.subprocess, "run", lambda *a, **k: pytest.fail("ctl appelé"))
    assert client.get("/listes/Bad..Nom").status_code == 422
    assert client.post("/listes/info/annonce", json={"sujet": "a\nBcc: x@y.fr", "message": "m"}).status_code == 422


def test_refus_du_ctl_rendu_en_422(admin, monkeypatch):
    monkeypatch.setattr(R.subprocess, "run", lambda argv, **k: subprocess.CompletedProcess(
        argv, 2, '{"success": false, "error": "liste inconnue"}', ""))
    r = client.get("/listes/info")
    assert r.status_code == 422 and "liste inconnue" in r.text


# ─── Public ──────────────────────────────────────────────────────────────────
def test_public_reponse_identique_et_limite(monkeypatch):
    monkeypatch.setattr(R, "LIMITEUR", R.Limiteur(par_ip=2, par_adresse=5, global_=50))
    codes = iter([0, 2])
    monkeypatch.setattr(R.subprocess, "run", lambda argv, **k: subprocess.CompletedProcess(
        argv, next(codes), "{}", ""))
    a = client.post("/listes/public/demande", data={"liste": "info", "adresse": "a@b.fr"})
    b = client.post("/listes/public/demande", data={"liste": "secrete", "adresse": "a@b.fr"})
    assert a.status_code == b.status_code == 200 and a.text == b.text
    c = client.post("/listes/public/demande", data={"liste": "info", "adresse": "c@b.fr"})
    assert c.status_code == 429


def test_public_pot_de_miel_sans_ctl(monkeypatch):
    monkeypatch.setattr(R.subprocess, "run", lambda *a, **k: pytest.fail("ctl appelé"))
    r = client.post("/listes/public/demande", data={"liste": "info", "adresse": "a@b.fr", "site": "x"})
    assert r.status_code == 200


def test_public_listes_sans_abonnes(monkeypatch):
    monkeypatch.setattr(R.subprocess, "run", lambda argv, **k: subprocess.CompletedProcess(
        argv, 0, json.dumps({"listes": [{"nom": "info", "adresse": "info@secubox.in", "type": "annonces"}]}), ""))
    r = client.get("/listes/public/listes")
    assert r.status_code == 200 and "abonnes" not in r.text


def test_limiteur_refus_ne_consomme_rien():
    lim = R.Limiteur(par_ip=1, par_adresse=9, global_=2, fenetre=100)
    assert lim.autoriser("1.1.1.1", "a@b.fr", 0)
    for _ in range(5):                       # une IP déjà au plafond ne doit pas épuiser le global
        assert not lim.autoriser("1.1.1.1", "c@b.fr", 1)
    assert lim.autoriser("2.2.2.2", "d@b.fr", 2)
    assert len(lim.traces["a:c@b.fr"]) == 0


@pytest.mark.parametrize("corps", ["[1]", '"x"', "5", "null"])
def test_public_json_non_objet_meme_reponse(corps, monkeypatch):
    monkeypatch.setattr(R, "LIMITEUR", R.Limiteur())
    monkeypatch.setattr(R.subprocess, "run", lambda *a, **k: pytest.fail("ctl appelé"))
    r = client.post("/listes/public/demande", content=corps, headers={"Content-Type": "application/json"})
    assert r.status_code == 200 and r.json()["message"] == R.REPONSE_PUBLIQUE


def test_limiteur_fenetre():
    lim = R.Limiteur(par_ip=1, par_adresse=9, global_=9, fenetre=10)
    assert lim.autoriser("1.2.3.4", "a@b.fr", 0)
    assert not lim.autoriser("1.2.3.4", "c@b.fr", 1)
    assert lim.autoriser("1.2.3.4", "c@b.fr", 11)
