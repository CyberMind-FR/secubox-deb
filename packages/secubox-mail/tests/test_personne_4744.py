# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4744 — boîtes externes rattachées à la PERSONNE (identifiant ext-…, secrets par usager), boîte locale facultative,
plusieurs boîtes par personne (plafond réglable), migration de l'ancien rangement par boîte locale."""
import importlib.util
import io
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

PKG = Path(__file__).resolve().parents[1]
SECRET = "S3cr3t-Mot!de:passe"


@pytest.fixture
def X(tmp_path, monkeypatch):
    for k, v in (("SECUBOX_MAIL_EXTERNES_SECRETS", "secrets"), ("SECUBOX_MAIL_EXTERNES_ETAT", "etat"),
                 ("SECUBOX_AUDIT_LOG", "audit.log"), ("CONFIG_FILE", "mail.toml"), ("SECUBOX_MAIL_ETAT", "arc")):
        monkeypatch.setenv(k, str(tmp_path / v))
    monkeypatch.setenv("TEMPLATES_DIR", str(PKG / "templates"))
    spec = importlib.util.spec_from_file_location("externes_4744", PKG / "lib" / "mail" / "externes.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    m._tmp = tmp_path
    m._vrai_comptes_lies = m.comptes_lies
    m.comptes_lies = lambda u: type("Tout", (), {"__contains__": lambda self, x: True})()   # liaison : test dédié #4746
    m.RESOLVEUR = lambda n: ["80.67.169.12"]                                                 # pas de DNS en test
    m.FREIN_GESTE_S = 0
    m.FREIN_JOUR = 100
    return m


class Exec:
    def __init__(self):
        self.appels = []

    def __call__(self, ct, *cmd, entree=None, timeout=120):
        self.appels.append((ct, cmd, entree))
        out = "/var/lib/roundcube/db.sqlite\n" if "grep -ho" in " ".join(cmd) else ""
        return subprocess.CompletedProcess(cmd, 0, out, "")


def ajout(X, ext, proprio="u-alice", local=None, **k):
    b = {"profil": "ovh", "user": ext, "password": SECRET, "proprietaire": proprio} | k
    if local:
        b["local_user"] = local
    return X.ajouter(b, "mail", "roundcube", Exec())


def mailctl(X, *args, entree=None):
    out = io.StringIO()
    old_out, old_in = sys.stdout, sys.stdin
    sys.stdout, sys.stdin = out, io.StringIO(json.dumps(entree) if entree is not None else "")
    try:
        rc = X.main(list(args))
    finally:
        sys.stdout, sys.stdin = old_out, old_in
    lignes = out.getvalue().strip().splitlines()
    return rc, (json.loads(lignes[-1]) if lignes else {}), out.getvalue()


def test_cinq_boites_sans_boite_locale_puis_plafond(X):
    ids = [ajout(X, f"perso{i}@exemple.fr")["id"] for i in range(5)]
    assert len(set(ids)) == 5 and all(X.RE_ID.match(i) for i in ids)
    d = X._tmp / "secrets" / "u-alice"
    assert oct(d.stat().st_mode & 0o777) == "0o700"
    for i in ids:
        f = d / (i + ".json")
        assert oct(f.stat().st_mode & 0o777) == "0o600"
        assert json.loads(f.read_text())["local_user"] is None
    with pytest.raises(ValueError, match="plafond atteint : 5"):
        ajout(X, "sixieme@exemple.fr")
    assert len(X.lister("u-alice")["externes"]) == 5
    # Sans boîte locale : aucune carte d'envoi, aucune identité webmail ; la règle d'usurpation couvre les 5 adresses.
    cartes = X.generer_postfix(X.entrees())
    assert all(t.strip() == "" for t in cartes.values())
    sql, voulues = X.sql_identites(X.entrees(), set())
    assert voulues == set() and "INSERT" not in sql
    assert X.generer_map(X.entrees()).count("\n") == 5


def test_plafond_reglable_lu_dans_mail_toml(X):
    (X._tmp / "mail.toml").write_text("[externes]\nmax_par_personne = 2\n")
    ajout(X, "a@exemple.fr")
    ajout(X, "b@exemple.fr")
    with pytest.raises(ValueError, match="plafond atteint : 2"):
        ajout(X, "c@exemple.fr")
    assert X.lister()["max_par_personne"] == 2
    for v in ("0", "true", '"9"', "999"):
        (X._tmp / "mail.toml").write_text(f"[externes]\nmax_par_personne = {v}\n")
        assert X.max_par_personne() == 5


def test_deux_boites_liees_a_la_meme_boite_locale(X):
    a = ajout(X, "moi@ovh-domaine.fr", local="moi@secubox.in")
    b = ajout(X, "moi@gmail.com", local="moi@secubox.in", profil="gmail")
    assert a["id"] != b["id"] and a["local_user"] == b["local_user"] == "moi@secubox.in"
    cartes = X.generer_postfix(X.entrees())
    login = cartes[X.PF_LOGIN].split("\n")
    assert "moi@gmail.com moi@secubox.in" in login and "moi@ovh-domaine.fr moi@secubox.in" in login
    assert "smtp.gmail.com" in cartes[X.PF_TRANSPORT] and "ssl0.ovh.net" in cartes[X.PF_TRANSPORT]
    sql, voulues = X.sql_identites(X.entrees(), set())
    assert voulues == {("moi@secubox.in", "moi@gmail.com"), ("moi@secubox.in", "moi@ovh-domaine.fr")}
    assert sql.count("INSERT INTO identities") == 2       # deux identités Roundcube distinctes


def test_adresse_unique_sur_la_box_message_neutre(X):
    ajout(X, "partagee@exemple.fr", proprio="u-bob")
    with pytest.raises(ValueError) as e:
        ajout(X, "partagee@exemple.fr")
    assert str(e.value) == "adresse externe refusée"
    with pytest.raises(X.Conflit):
        ajout(X, "partagee@exemple.fr", proprio=None)     # administrateur : conflit explicite


def test_isolement_par_identifiant(X):
    i = ajout(X, "a@exemple.fr")["id"]
    for fn in (lambda: X.lier(i, "b@secubox.in", "", "", Exec(), proprio="u-bob"),
               lambda: X.retirer(i, "", "", Exec(), proprio="u-bob"),
               lambda: X.etat_boite(i, "u-bob")):
        with pytest.raises(X.Inconnue):
            fn()
    for mauvais in ("../u-alice/" + i, "alice@secubox.in", "ext-ZZZ", ""):
        rc, _d, _o = mailctl(X, "etat", mauvais)
        assert rc == 2
    assert X.lister("u-bob")["externes"] == []


def test_proprietaire_admin_reserve(X):
    with pytest.raises(ValueError):
        ajout(X, "a@exemple.fr", proprio="admin")
    i = ajout(X, "a@exemple.fr", proprio=None)["id"]
    assert (X._tmp / "secrets" / "admin" / (i + ".json")).exists()


def test_lier_et_delier_audite(X):
    i = ajout(X, "a@exemple.fr")["id"]
    p = X.lier(i, "alice@secubox.in", "mail", "roundcube", Exec(), proprio="u-alice")
    assert p["local_user"] == "alice@secubox.in"
    assert X.generer_postfix(X.entrees())[X.PF_LOGIN].strip() == "a@exemple.fr alice@secubox.in"
    assert X.lier(i, "-", "mail", "roundcube", Exec(), proprio="u-alice")["local_user"] is None
    assert X.generer_postfix(X.entrees())[X.PF_LOGIN].strip() == ""
    with pytest.raises(ValueError):
        X.lier(i, "a@exemple.fr", "", "", Exec())
    audit = [json.loads(x) for x in (X._tmp / "audit.log").read_text().splitlines()]
    assert [x["boite"] for x in audit if x["action"] == "mail_externe_liaison"] == ["alice@secubox.in", None]


def test_regles_sans_boite_locale_politique_seule(X, monkeypatch):
    i = ajout(X, "a@exemple.fr")["id"]
    e = X.trouver(i)
    assert X.requete(e, {})["boite"] == "a@exemple.fr"
    vus = []
    arc = X._arc()
    monkeypatch.setattr(arc, "lire_regles", lambda c, b: vus.append(b) or dict(arc.REGLES_DEFAUT))
    (X._tmp / "arc").mkdir()
    (X._tmp / "arc" / "arc.db").write_text("")
    _pol, regles = X.regles_de(None)
    assert regles == arc.REGLES_DEFAUT and vus == []      # aucune règle personnelle lue sans boîte locale


def _ancien(X, local, ext, **k):
    d = X._tmp / "secrets"
    d.mkdir(parents=True, exist_ok=True)
    c = {"local_user": local, "mode": "filtre", "profil": "ovh", "adresse": ext, "user": ext, "host": "ssl0.ovh.net",
         "port": 993, "smtp_host": "ssl0.ovh.net", "smtp_port": 465, "envoi": True, "deplacer": False,
         "depuis": "2026-12-01T00:00:00Z", "password": SECRET, "ssl": "imaps", "proprietaire": None,
         "suspendu": False} | k
    f = d / (local + ".json")
    f.write_text(json.dumps(c))
    os.chmod(f, 0o600)
    return f


def test_migration_deplace_secrets_garde_tout_et_idempotente(X):
    _ancien(X, "alice@secubox.in", "alice@perso.fr", proprietaire="u-alice", suspendu=True, deplacer=True)
    _ancien(X, "admin@secubox.in", "admin@perso.fr")
    (X._tmp / "etat").mkdir()
    (X._tmp / "etat" / "alice@secubox.in.json").write_text(json.dumps({"filtres_total": 7, "dossiers": {"INBOX": {"dernier_uid": 3}}}))
    rc, d, sortie = mailctl(X, "migrer")
    assert rc == 0 and len(d["migrees"]) == 2 and d["ignorees"] == 0
    assert SECRET not in sortie and SECRET not in (X._tmp / "audit.log").read_text()
    par_adresse = {e["adresse"]: e for e in X.entrees()}
    a = par_adresse["alice@perso.fr"]
    assert a["proprietaire"] == "u-alice" and a["suspendu"] is True and a["deplacer"] is True
    assert a["local_user"] == "alice@secubox.in" and a["password"] == SECRET and a["depuis"] == "2026-12-01T00:00:00Z"
    f = X._tmp / "secrets" / "u-alice" / (a["id"] + ".json")
    assert oct(f.stat().st_mode & 0o777) == "0o600" and oct(f.parent.stat().st_mode & 0o777) == "0o700"
    assert (X._tmp / "secrets" / "admin" / (par_adresse["admin@perso.fr"]["id"] + ".json")).exists()
    # état du filtrage repris sous l'identifiant
    assert json.loads((X._tmp / "etat" / (a["id"] + ".json")).read_text())["filtres_total"] == 7
    assert not (X._tmp / "etat" / "alice@secubox.in.json").exists()
    # anciens fichiers sauvegardés à part (0700/0600), plus à la racine
    sauve = X._tmp / "secrets" / ".avant-4744"
    assert oct(sauve.stat().st_mode & 0o777) == "0o700"
    assert sorted(p.name for p in sauve.iterdir()) == ["admin@secubox.in.json", "alice@secubox.in.json"]
    assert all(oct(p.stat().st_mode & 0o777) == "0o600" for p in sauve.iterdir())
    assert not list((X._tmp / "secrets").glob("*.json"))
    audit = [json.loads(x) for x in (X._tmp / "audit.log").read_text().splitlines()]
    assert sum(1 for x in audit if x["action"] == "mail_externe_migration") == 2
    # idempotente : une seconde passe ne change rien
    rc, d, _ = mailctl(X, "migrer")
    assert rc == 0 and d == {"migrees": [], "ignorees": 0, "occupees": 0, "bloquee": False} and len(X.entrees()) == 2


def test_migration_reprise_apres_interruption_et_entree_illisible(X):
    _ancien(X, "alice@secubox.in", "alice@perso.fr", proprietaire="u-alice")
    X.migrer()
    _ancien(X, "alice@secubox.in", "alice@perso.fr", proprietaire="u-alice")     # ancien fichier revenu (interruption)
    (X._tmp / "secrets" / "casse.json").write_text("{pas du json")
    d = X.migrer()
    assert len(X.entrees()) == 1 and d["ignorees"] == 1
    assert d["migrees"][0]["id"] == X.entrees()[0]["id"]
    assert (X._tmp / "secrets" / "casse.json").exists()


def test_postinst_migre_avant_deploy():
    post = (PKG / "debian" / "postinst").read_text()
    assert "mailctl externes migrer" in post
    assert post.index("mailctl externes migrer") < post.index("mailctl externes deploy")


def test_api_identifiants_et_boite_locale_facultative():
    api = (PKG / "api" / "routers" / "externes.py").read_text()
    for route in ('@router.delete("/mon-courrier/externes/{ident}")', '@router.post("/mon-courrier/externes/{ident}/filtrer")',
                  '@router.post("/mon-courrier/externes/{ident}/lier")', '@router.post("/externes/{ident}/lier", dependencies=[Depends(require_jwt)])'):
        assert route in api
    assert "lier_boite_locale: bool = False" in api
    assert '"local_user": boite_de_session(qui) if lier else None' in api
    html = (PKG / "www" / "mail" / "mon-courrier.html").read_text()
    assert 'name="lier"' in html and "encodeURIComponent(e.id)" in html


# ─── Relecture #4746 ─────────────────────────────────────────────────────────
def _lies(X, monkeypatch, liens):
    """Base sbx factice : {user_uuid: [comptes email liés]}."""
    import sqlite3
    db = X._tmp / "sbx.db"
    c = sqlite3.connect(db)
    c.execute("CREATE TABLE IF NOT EXISTS sbx_app_links (user_uuid TEXT, app TEXT, app_id TEXT)")
    for u, comptes in liens.items():
        for a in comptes:
            c.execute("INSERT INTO sbx_app_links VALUES (?, 'email', ?)", (u, a))
    c.commit()
    c.close()
    monkeypatch.setattr(X, "SBX_DB", str(db))
    monkeypatch.setattr(X, "comptes_lies", X._vrai_comptes_lies)


def test_lier_libre_service_freine(X, monkeypatch):
    _lies(X, monkeypatch, {"u-alice": ["alice@secubox.in"]})
    i = ajout(X, "a@exemple.fr")["id"]
    X.FREIN_GESTE_S = 60
    with pytest.raises(X.Frein):
        X.lier(i, "alice@secubox.in", "", "", Exec(), proprio="u-alice")
    assert X.trouver(i)["local_user"] is None


def test_local_user_doit_etre_le_compte_lie_de_la_personne(X, monkeypatch):
    _lies(X, monkeypatch, {"u-alice": ["alice@secubox.in"], "u-bob": ["bob@secubox.in"]})
    with pytest.raises(ValueError, match="non liée"):
        ajout(X, "a@exemple.fr", local="bob@secubox.in")                   # add --proprietaire
    i = ajout(X, "a@exemple.fr", local="alice@secubox.in")["id"]
    with pytest.raises(ValueError, match="non liée"):
        X.lier(i, "bob@secubox.in", "", "", Exec(), proprio="u-alice")     # lier --proprietaire
    with pytest.raises(ValueError, match="non liée"):
        X.lier(i, "bob@secubox.in", "", "", Exec())                        # admin : boîte à propriétaire
    assert X.lier(i, "-", "", "", Exec())["local_user"] is None            # délier : toujours permis
    j = ajout(X, "adm@exemple.fr", proprio=None)["id"]
    assert X.lier(j, "bob@secubox.in", "", "", Exec())["local_user"] == "bob@secubox.in"   # boîte d'admin : libre


def test_declarations_sous_verrou(X):
    import fcntl
    os.makedirs(X.ETAT, exist_ok=True)
    fd = os.open(os.path.join(X.ETAT, "declarations.lock"), os.O_RDWR | os.O_CREAT)
    fcntl.flock(fd, fcntl.LOCK_EX)
    X.ATTENTE_DECLARATION_S = 0.2
    try:
        with pytest.raises(X.Conflit, match="déclaration en cours"):
            ajout(X, "a@exemple.fr")
    finally:
        os.close(fd)
    assert X.entrees() == []


def test_profils_imposent_leurs_hotes_et_hote_public_pour_tous(X, monkeypatch):
    vus = []
    monkeypatch.setattr(X, "hote_public", lambda h, resoudre=None: vus.append(h) or h)
    p = ajout(X, "a@exemple.fr", host="evil.exemple.fr", smtp_host="evil.exemple.fr", port=143, smtp_port=25)
    assert (p["host"], p["port"], p["smtp_host"], p["smtp_port"]) == ("ssl0.ovh.net", 993, "ssl0.ovh.net", 465)
    assert vus == ["ssl0.ovh.net", "ssl0.ovh.net"]


def test_migration_bloquee_code_7_audit(X):
    _ancien(X, "alice@secubox.in", "alice@perso.fr")
    (X._tmp / "secrets" / "casse.json").write_text("{x")
    rc, d, _ = mailctl(X, "migrer")
    assert rc == 7 and d["ignorees"] == 1 and d["bloquee"] is True
    assert "mail_externe_migration_bloquee" in (X._tmp / "audit.log").read_text()


def test_migration_attend_le_verrou_de_l_ancienne_boite(X):
    import fcntl
    _ancien(X, "alice@secubox.in", "alice@perso.fr")
    os.makedirs(X.ETAT, exist_ok=True)
    fd = os.open(os.path.join(X.ETAT, "alice@secubox.in.lock"), os.O_RDWR | os.O_CREAT)
    fcntl.flock(fd, fcntl.LOCK_EX)
    try:
        d = X.migrer()
    finally:
        os.close(fd)
    assert d["occupees"] == 1 and d["migrees"] == [] and (X._tmp / "secrets" / "alice@secubox.in.json").exists()


def test_migration_annuler_restaure(X):
    _ancien(X, "alice@secubox.in", "alice@perso.fr", proprietaire="u-alice")
    (X._tmp / "etat").mkdir()
    (X._tmp / "etat" / "alice@secubox.in.json").write_text('{"filtres_total": 4}')
    X.migrer()
    rc, d, sortie = mailctl(X, "migrer", "--annuler")
    assert rc == 0 and len(d["restaurees"]) == 1 and SECRET not in sortie
    f = X._tmp / "secrets" / "alice@secubox.in.json"
    assert json.loads(f.read_text())["password"] == SECRET and oct(f.stat().st_mode & 0o777) == "0o600"
    assert X.entrees() == [] and json.loads((X._tmp / "etat" / "alice@secubox.in.json").read_text())["filtres_total"] == 4
    assert "mail_externe_migration_annulee" in (X._tmp / "audit.log").read_text()
    rc, d, _ = mailctl(X, "migrer", "--annuler")
    assert rc == 0 and d["restaurees"] == []


def test_postinst_ne_deploie_pas_si_migration_bloquee():
    post = (PKG / "debian" / "postinst").read_text()
    bloc = post[post.index("mailctl externes migrer"):post.index("mailctl externes deploy")]
    assert "_mig_rc" in bloc and "migration des boîtes externes bloquée" in bloc
