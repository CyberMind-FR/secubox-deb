# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4740 — boîtes externes en libre-service (moteur lib/mail/externes.py) : propriétaire, isolement, plafond,
suspension, délai entre deux filtrages demandés par une personne, audit avec l'acteur."""
import datetime as dt
import importlib.util
import io
import json
import subprocess
import sys
from pathlib import Path

import pytest

PKG = Path(__file__).resolve().parents[1]
SECRET = "S3cr3t-Mot!de:passe"


@pytest.fixture
def X(tmp_path, monkeypatch):
    for k, v in (("SECUBOX_MAIL_EXTERNES_SECRETS", "secrets"), ("SECUBOX_MAIL_EXTERNES_ETAT", "etat"),
                 ("SECUBOX_AUDIT_LOG", "audit.log"), ("CONFIG_FILE", "absent.toml"), ("SECUBOX_MAIL_ETAT", "arc")):
        monkeypatch.setenv(k, str(tmp_path / v))
    monkeypatch.setenv("TEMPLATES_DIR", str(PKG / "templates"))
    spec = importlib.util.spec_from_file_location("externes_4740", PKG / "lib" / "mail" / "externes.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    m._tmp = tmp_path
    m._vrai_comptes_lies = m.comptes_lies
    m.comptes_lies = lambda u: type("Tout", (), {"__contains__": lambda self, x: True})()   # liaison : test dédié #4746
    m.RESOLVEUR = lambda n: ["80.67.169.12"]                                                 # pas de DNS en test
    m.FREIN_GESTE_S = 0          # le frein par personne a son propre test
    return m


class Exec:
    def __init__(self, sortie=None):
        self.appels, self.sortie = [], sortie

    def __call__(self, ct, *cmd, entree=None, timeout=120):
        self.appels.append((ct, cmd, entree))
        out = json.dumps(self.sortie) if (self.sortie and "python3" in cmd) else ""
        if "grep -ho" in " ".join(cmd):
            out = "/var/lib/roundcube/db.sqlite\n"
        return subprocess.CompletedProcess(cmd, 0, out, "")


def ajout(X, local="alice@secubox.in", ext="alice@perso.fr", proprio="alice", **k):
    b = {"local_user": local, "profil": "ovh", "user": ext, "password": SECRET, "proprietaire": proprio} | k
    return X.ajouter(b, "mail", "roundcube", Exec())


def mailctl(X, *args, entree=None, monkeypatch=None):
    out = io.StringIO()
    old_out, old_in = sys.stdout, sys.stdin
    sys.stdout, sys.stdin = out, io.StringIO(json.dumps(entree) if entree is not None else "")
    try:
        rc = X.main(list(args))
    finally:
        sys.stdout, sys.stdin = old_out, old_in
    lignes = out.getvalue().strip().splitlines()
    return rc, (json.loads(lignes[-1]) if lignes else {})


def test_proprietaire_garde_et_liste_filtree(X):
    p = ajout(X)
    assert p["proprietaire"] == "alice" and p["suspendu"] is False and "password" not in p
    ajout(X, local="bob@secubox.in", ext="bob@perso.fr", proprio="bob")
    assert [e["adresse"] for e in X.lister("alice")["externes"]] == ["alice@perso.fr"]
    assert len(X.lister()["externes"]) == 2
    assert X.lister()["max_par_personne"] == 5


def test_proprietaire_invalide_refuse(X):
    for v in ("../x", "a b", "a;b", "x" * 80):
        with pytest.raises(ValueError):
            ajout(X, proprio=v)


def test_isolement_autre_personne_inconnue(X):
    i = ajout(X)["id"]
    for fn in (lambda: X.regler_deplacer(i, True, "bob"),
               lambda: X.retirer(i, "", "", Exec(), proprio="bob"),
               lambda: X.etat_boite(i, "bob"),
               lambda: X.lier(i, "bob@secubox.in", "", "", Exec(), proprio="bob"),
               lambda: X.relever("mail", i, Exec(), proprio="bob")):
        with pytest.raises(X.Inconnue):
            fn()
    assert (X._tmp / "secrets" / "alice" / (i + ".json")).exists()
    # même erreur qu'une boîte qui n'existe pas : pas d'énumération
    with pytest.raises(X.Inconnue):
        X.etat_boite("ext-000000000000", "bob")


def test_personne_ne_remplace_pas_la_boite_d_autrui(X):
    i = ajout(X, proprio=None)["id"]            # déclarée par l'administrateur
    with pytest.raises(ValueError):
        ajout(X, ext="autre@perso.fr", proprio="alice", remplacer=True, id=i)
    assert X.trouver(i)["proprietaire"] is None and X.trouver(i)["adresse"] == "alice@perso.fr"


def test_remplacement_admin_garde_proprietaire_et_suspension(X):
    i = ajout(X)["id"]
    X.suspendre(i, True)
    p = ajout(X, ext="alice2@perso.fr", proprio=None, remplacer=True, id=i)
    assert p["proprietaire"] == "alice" and p["suspendu"] is True and p["id"] == i


def test_plafond_par_personne(X):
    for i in range(5):
        ajout(X, local=f"b{i}@secubox.in", ext=f"x{i}@perso.fr", proprio="alice")
    with pytest.raises(ValueError, match="plafond"):
        ajout(X, local="b9@secubox.in", ext="x9@perso.fr", proprio="alice")
    ajout(X, local="b9@secubox.in", ext="x9@perso.fr", proprio="bob")      # le plafond est par personne


def test_suspension_refuse_filtrage_et_retrait_usager(X):
    i = ajout(X)["id"]
    p = X.suspendre(i, True)
    assert p["suspendu"] is True and X.etat_boite(i)["suspendu"] is True
    ex = Exec(sortie={"ok": True})
    r = X.relever("mail", i, ex)
    assert r[i] == {"ok": False, "erreur": "suspendue"}
    assert not any("python3" in c for _ct, c, _e in ex.appels)
    with pytest.raises(ValueError, match="suspendue"):
        X.retirer(i, "", "", Exec(), proprio="alice")
    X.suspendre(i, False)
    assert X.relever("mail", i, Exec(sortie={"ok": True}))[i]["ok"] is True
    audit = (X._tmp / "audit.log").read_text()
    assert '"mail_externe_suspension"' in audit


def test_delai_usager_entre_deux_filtrages(X):
    i = ajout(X)["id"]
    r1 = X.relever("mail", i, Exec(sortie={"ok": True}), usager=True, proprio="alice")
    assert r1[i]["ok"] is True
    assert X.etat_boite(i, "alice")["trop_tot"] is True
    ex = Exec(sortie={"ok": True})
    r2 = X.relever("mail", i, ex, usager=True, proprio="alice")
    assert r2[i] == {"ok": False, "erreur": "trop_tot"}
    assert not any("python3" in c for _ct, c, _e in ex.appels)
    # l'administrateur n'est pas limité
    assert X.relever("mail", i, Exec(sortie={"ok": True}))[i]["ok"] is True
    vieux = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(seconds=X.DELAI_USAGER_S + 5)).strftime("%Y-%m-%dT%H:%M:%SZ")
    assert not X.trop_tot({"lancement": vieux}) and not X.trop_tot({}) and not X.trop_tot({"lancement": "x"})


def test_personne_ne_lance_pas_toutes_les_boites(X):
    ajout(X)
    with pytest.raises(ValueError):
        X.relever("mail", None, Exec(), proprio="alice")


def test_mailctl_proprietaire_code_5_et_options(X, monkeypatch):
    i = ajout(X)["id"]
    monkeypatch.setenv("SBX_ACTEUR", "bob")
    rc, d = mailctl(X, "deplacer", i, "on", "--proprietaire", "bob")
    assert rc == 5 and d["error"] == "boîte inconnue"
    rc, d = mailctl(X, "list", "--proprietaire", "bob")
    assert rc == 0 and d["externes"] == []
    # suspendre : jamais en libre-service
    rc, _d = mailctl(X, "suspendre", i, "on", "--proprietaire", "alice")
    assert rc == 1
    rc, _d = mailctl(X, "migrer", "--proprietaire", "alice")              # migrer : jamais en libre-service
    assert rc == 1
    # add --proprietaire : le propriétaire et « remplacer » viennent de l'option, pas du corps
    rc, d = mailctl(X, "add", "--proprietaire", "bob", entree={
        "local_user": "bob@secubox.in", "profil": "ovh", "user": "bob@perso.fr", "password": SECRET,
        "proprietaire": "alice", "remplacer": False})
    assert rc in (0, 3) and d["proprietaire"] == "bob" and d["id"] != i


def test_audit_avec_acteur_sans_secret(X, monkeypatch):
    monkeypatch.setenv("SBX_ACTEUR", "alice")
    i = ajout(X)["id"]
    X.regler_deplacer(i, True, "alice")
    X.retirer(i, "", "", Exec(), proprio="alice")
    lignes = [json.loads(x) for x in (X._tmp / "audit.log").read_text().splitlines()]
    actions = {x["action"]: x for x in lignes}
    for a in ("mail_externe_ajout", "mail_externe_deplacer", "mail_externe_retrait"):
        assert actions[a]["acteur"] == "alice" and actions[a]["proprietaire"] == "alice"
    assert SECRET not in (X._tmp / "audit.log").read_text()


def test_regles_de_la_personne_et_violet_impose(X):
    plan = X.plan_regles({"rouge": "aucun", "orange": "aucun"}, {})
    assert plan[0] == {"si": {"couleurs": ["violet"]}, "dossier": X._arc().QUARANTAINE, "stop": True}


def test_preconfig_lue_par_la_liste(X):
    (X._tmp / "etat").mkdir(parents=True, exist_ok=True)
    (X._tmp / "etat" / "preconfig.json").write_text('{"ok": false, "ts": "2026-12-15T00:00:00Z"}')
    assert X.lister()["preconfig"]["ok"] is False


def test_mailctl_webmail_preconfig():
    src = (PKG / "sbin" / "mailctl").read_text()
    assert "webmail-preconfig) cmd_webmail_preconfig ;;" in src
    assert 'poser_preconfig "$wc" "$script" "$pre_gen" $WEBMAIL_GREFFONS' in src
    assert 'poser_preconfig "$wc" "$script" "$tmp"' in src


@pytest.mark.parametrize("langue", ["en-US", "en-GB", "de-DE", "es-ES", "it-IT"])
def test_i18n_mon_courrier_externes_complet(langue):
    import re
    html = (PKG / "www" / "mail" / "mon-courrier.html").read_text()
    cles = set(re.findall(r'(?:data-i18n="|T\(")(mc\.ext[^"]*)"', html))
    assert len(cles) >= 25
    d = json.loads((PKG / "www" / "mail" / "i18n" / f"{langue}.json").read_text())
    assert not [k for k in cles if not d.get(k)]
    for k in cles:                                   # mêmes paramètres que la source fr
        fr = re.search(r'T\("' + re.escape(k) + r'", "([^"]*)"', html)
        if fr:
            assert set(re.findall(r"\{\w+\}", fr.group(1))) == set(re.findall(r"\{\w+\}", d[k])), k


def test_frein_par_personne_ajout_retrait(X):
    X.FREIN_GESTE_S = 60
    i = ajout(X)["id"]
    with pytest.raises(X.Frein):
        X.retirer(i, "", "", Exec(), proprio="alice")      # moins d'une minute
    assert (X._tmp / "secrets" / "alice" / (i + ".json")).exists()
    t0 = dt.datetime(2026, 12, 15, tzinfo=dt.timezone.utc)
    X.FREIN_GESTE_S = 0
    for i in range(X.FREIN_JOUR):
        X.freiner("bob", t0 + dt.timedelta(minutes=2 * i))
    with pytest.raises(X.Frein):
        X.freiner("bob", t0 + dt.timedelta(hours=1))
    X.freiner("bob", t0 + dt.timedelta(hours=25))                         # fenêtre de 24 h glissante
    rc, _d = mailctl(X, "add", "--proprietaire", "alice", entree={
        "local_user": "alice2@secubox.in", "profil": "ovh", "user": "a2@perso.fr", "password": SECRET})
    assert rc == 0


def test_mailctl_frein_code_6(X, monkeypatch):
    X.FREIN_GESTE_S = 60
    i = ajout(X)["id"]
    rc, d = mailctl(X, "del", i, "--proprietaire", "alice")
    assert rc == 6 and "minute" in d["error"]


def test_message_neutre_adresse_declaree_ailleurs(X):
    ajout(X, proprio="bob", local="bob@secubox.in", ext="partagee@perso.fr")
    with pytest.raises(ValueError) as e:
        ajout(X, ext="partagee@perso.fr")
    assert str(e.value) == "adresse externe refusée"


def test_retrait_sous_verrou(X):
    i = ajout(X)["id"]
    fd = X.verrou(i)
    try:
        with pytest.raises(X.Conflit):
            X.retirer(i, "", "", Exec(), proprio="alice")
    finally:
        X.lacher(fd)
    assert (X._tmp / "secrets" / "alice" / (i + ".json")).exists()


def test_pose_seulement_si_configuration_changee(X):
    ex = Exec()
    i = X.ajouter({"local_user": "alice@secubox.in", "profil": "ovh", "user": "alice@perso.fr", "password": SECRET,
                   "proprietaire": "alice"}, "mail", "roundcube", ex)["id"]
    n = len(ex.appels)
    assert n > 0
    assert X.appliquer_tout("mail", "roundcube", ex) == [] and len(ex.appels) == n          # inchangé : rien reposé
    X.regler_deplacer(i, True)                                                              # hors pose : rien
    assert X.appliquer_tout("mail", "roundcube", ex) == [] and len(ex.appels) == n
    X.appliquer_tout("mail", "roundcube", ex, forcer=True)                                  # deploy : toujours
    assert len(ex.appels) > n
    assert SECRET not in (X._tmp / "etat" / "pose.empreinte").read_text()


def test_hote_reverifie_au_filtrage():
    src = (PKG / "lib" / "mail" / "externes_releve.py").read_text()
    assert "hote_public(host, port)" in src and "is_global" in src


def test_libre_service_ports_imposes():
    api = (PKG / "api" / "routers" / "externes.py").read_text()
    corps = api.split("class MonExterne", 1)[1].split("def _personne", 1)[0]
    assert "port:" not in corps.replace("smtp_host", "")
    assert '"port": 993, "smtp_port": 465' in api
