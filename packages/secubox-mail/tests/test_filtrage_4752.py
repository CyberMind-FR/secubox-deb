# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4752 — statistiques de filtrage (relevé rspamd par différence, remise à zéro, double tampon, passe dégradée) et
option « filtrer automatiquement » des boîtes externes (défaut non, minuterie qui ignore les boîtes non activées,
suspendues, en attente ou à reconnecter)."""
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
T0 = dt.datetime(2026, 12, 15, 10, 0, tzinfo=dt.timezone.utc)


def charger(nom, fichier):
    spec = importlib.util.spec_from_file_location(nom, PKG / "lib" / "mail" / fichier)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


@pytest.fixture
def X(tmp_path, monkeypatch):
    for k, v in (("SECUBOX_MAIL_EXTERNES_SECRETS", "secrets"), ("SECUBOX_MAIL_EXTERNES_ETAT", "etat"),
                 ("SECUBOX_AUDIT_LOG", "audit.log"), ("CONFIG_FILE", "absent.toml"), ("SECUBOX_MAIL_ETAT", "arc")):
        monkeypatch.setenv(k, str(tmp_path / v))
    monkeypatch.setenv("TEMPLATES_DIR", str(PKG / "templates"))
    m = charger("externes_4752", "externes.py")
    m._tmp = tmp_path
    m.comptes_lies = lambda u: type("Tout", (), {"__contains__": lambda self, x: True})()
    m.RESOLVEUR = lambda n: ["80.67.169.12"]
    m.FREIN_GESTE_S = 0
    return m


@pytest.fixture
def F(tmp_path, monkeypatch):
    monkeypatch.setenv("SECUBOX_MAIL_FILTRAGE_ETAT", str(tmp_path / "filtrage"))
    monkeypatch.setenv("SECUBOX_MAIL_FILTRAGE_CACHE", str(tmp_path / "cache" / "filtrage-stats.json"))
    return charger("filtrage_4752", "filtrage_stats.py")


class Exec:
    """Faux lxc-attach : sortie de filtrage pour python3, réussite ailleurs ; garde les appels."""
    def __init__(self, sortie=None):
        self.appels, self.sortie = [], sortie or {"ok": True, "filtres": 1, "couleurs": {"bleu": 1}}

    def __call__(self, ct, *cmd, entree=None, timeout=120):
        self.appels.append(cmd)
        out = json.dumps(self.sortie) if "python3" in cmd else ""
        if "grep -ho" in " ".join(cmd):
            out = "/var/lib/roundcube/db.sqlite\n"
        return subprocess.CompletedProcess(cmd, 0, out, "")

    def filtrages(self):
        return [c for c in self.appels if "python3" in c]


def ajout(X, ext="alice@perso.fr", proprio="alice", **k):
    b = {"local_user": None, "profil": "ovh", "user": ext, "password": SECRET, "proprietaire": proprio} | k
    return X.ajouter(b, "mail", "roundcube", Exec())


def mailctl(X, *args):
    out = io.StringIO()
    old = sys.stdout
    sys.stdout = out
    try:
        rc = X.main(list(args))
    finally:
        sys.stdout = old
    lignes = out.getvalue().strip().splitlines()
    return rc, (json.loads(lignes[-1]) if lignes else {})


def stat(scanned, reject=0, add=0, grey=0, no=None, uptime=100):
    no = scanned - reject - add - grey if no is None else no
    return json.dumps({"version": "3.4", "uptime": uptime, "scanned": scanned, "learned": 0,
                       "actions": {"reject": reject, "soft reject": 0, "rewrite subject": 0, "add header": add,
                                   "greylist": grey, "no action": no}, "spam_count": reject + add, "ham_count": no})


class Rspamd:
    """Faux conteneur pour filtrage_stats : rspamc -j stat et redis (antivirus)."""
    def __init__(self, sortie, rc=0, av=""):
        self.sortie, self.rc, self.av = sortie, rc, av

    def __call__(self, ct, *cmd, timeout=30):
        if cmd[:2] == ("rspamc", "-j"):
            return subprocess.CompletedProcess(cmd, self.rc, self.sortie if self.rc == 0 else "", "")
        return subprocess.CompletedProcess(cmd, 0, self.av, "")


class SansExternes:
    COULEURS = ("vert", "bleu", "jaune", "orange", "rouge", "violet")

    def entrees(self):
        return []


# ─── Relevé rspamd ───────────────────────────────────────────────────────────
def test_premiere_passe_pose_la_base_sans_attribuer(F):
    r = F.integrer({}, F.analyser_stat(stat(336, reject=11, add=11, grey=45)), T0)
    assert r["dernier"]["scanned"] == 336 and r["jours"] == {} and r["remise"] is False


def test_difference_entre_deux_passes(F):
    r = F.integrer({}, F.analyser_stat(stat(100, reject=2)), T0)
    r = F.integrer(r, F.analyser_stat(stat(130, reject=5, grey=4)), T0 + dt.timedelta(minutes=15))
    j = r["jours"]["2026-12-15"]
    assert j["analyses"] == 30 and j["actions"]["reject"] == 3 and j["actions"]["greylist"] == 4
    assert j["actions"]["no action"] == 23


def test_compteur_rspamd_remis_a_zero(F):
    """Redémarrage de rspamd sans statistiques gardées : les compteurs repartent de 0. La passe compte la valeur
    courante entière, jamais un écart négatif, et la remise est notée."""
    r = F.integrer({}, F.analyser_stat(stat(500, reject=20)), T0)
    r = F.integrer(r, F.analyser_stat(stat(520, reject=21)), T0 + dt.timedelta(minutes=15))
    r = F.integrer(r, F.analyser_stat(stat(7, reject=1, uptime=30)), T0 + dt.timedelta(minutes=30))
    j = r["jours"]["2026-12-15"]
    assert j["analyses"] == 20 + 7 and j["actions"]["reject"] == 1 + 1
    assert all(v >= 0 for v in j["actions"].values())
    assert r["remise"] is True and r["remises"] == 1 and r["derniere_remise"]


def test_redemarrage_avec_statistiques_gardees_n_est_pas_une_remise(F):
    """Constat gk2 (15/12) : uptime 830 s mais scanned 336 : rspamd garde ses compteurs ; seul un compteur qui baisse
    est une remise."""
    r = F.integrer({}, F.analyser_stat(stat(300, uptime=90000)), T0)
    r = F.integrer(r, F.analyser_stat(stat(336, uptime=830)), T0 + dt.timedelta(minutes=15))
    assert r["remise"] is False and r["jours"]["2026-12-15"]["analyses"] == 36


def test_releve_garde_90_jours(F):
    r = {}
    for i in range(100):
        r = F.integrer(r, F.analyser_stat(stat(10 * i)), T0 + dt.timedelta(days=i))
    assert len(r["jours"]) == 90 and min(r["jours"]) == (T0 + dt.timedelta(days=10)).date().isoformat()


def test_stat_illisible(F):
    for texte in ("", "pas du json", json.dumps({"scanned": 1}), json.dumps({"scanned": -1, "actions": {}})):
        with pytest.raises(F.Illisible):
            F.analyser_stat(texte)


def test_antivirus_lu_par_jour(F):
    sortie = "@@sbx:antivirus:20261214\nvirus\n2\ninjoignable\n1\n@@sbx:antivirus:20261215\n"
    assert F.analyser_av(sortie) == {"2026-12-14": {"virus": 2, "injoignable": 1},
                                     "2026-12-15": {"virus": 0, "injoignable": 0}}


# ─── Cache en double tampon ──────────────────────────────────────────────────
def test_double_tampon_et_passe_degradee(F):
    F.collecter("mail", Rspamd(stat(100)), SansExternes(), T0)
    c1 = F.collecter("mail", Rspamd(stat(140, reject=3), av="@@sbx:antivirus:20261215\nvirus\n1\n"), SansExternes(),
                     T0 + dt.timedelta(minutes=15))
    assert c1["local"]["ok"] is True
    jour = c1["local"]["par_jour"][-1]
    assert jour["analyses"] == 40 and jour["actions"]["reject"] == 3 and jour["antivirus"]["virus"] == 1
    assert Path(F.CACHE + ".prec").is_file()            # l'ancien cache est gardé à côté
    releve_avant = Path(F.chemin_releve()).read_text()

    # Conteneur arrêté : la partie locale complète précédente est reprise, marquée dégradée ; relevé intact.
    c2 = F.collecter("mail", Rspamd("", rc=1), SansExternes(), T0 + dt.timedelta(minutes=30))
    assert c2["local"]["degrade"] is True and c2["local"]["ok"] is False and c2["local"]["erreur"]
    assert c2["local"]["par_jour"][-1]["analyses"] == 40
    assert Path(F.chemin_releve()).read_text() == releve_avant
    assert F.lire_cache()["local"]["par_jour"][-1]["analyses"] == 40

    # Passe suivante réussie : l'écart depuis la dernière BONNE passe, rien de perdu.
    c3 = F.collecter("mail", Rspamd(stat(150, reject=3)), SansExternes(), T0 + dt.timedelta(minutes=45))
    assert c3["local"]["par_jour"][-1]["analyses"] == 50


def test_cache_invalide_jamais_publie(F):
    F.collecter("mail", Rspamd(stat(1)), SansExternes(), T0)
    avant = Path(F.CACHE).read_text()
    with pytest.raises(ValueError):
        F.publier({"genere": "x"})
    assert Path(F.CACHE).read_text() == avant and not Path(F.CACHE + ".new").exists()


def test_cache_relu_depuis_prec(F):
    F.collecter("mail", Rspamd(stat(1)), SansExternes(), T0)
    F.collecter("mail", Rspamd(stat(2)), SansExternes(), T0 + dt.timedelta(minutes=15))
    Path(F.CACHE).write_text("{tronqué")
    assert F.lire_cache()["genere"] == "2026-12-15T10:00:00Z"


def test_bloc_externes_par_jour(X, F):
    p = ajout(X)
    X.relever("mail", p["id"], executer=Exec({"ok": True, "filtres": 3, "deplaces": 1, "couleurs": {"rouge": 2, "vert": 1}}))
    b = F.bloc_externes(X)
    assert len(b) == 1 and b[0]["filtres_total"] == 3 and b[0]["deplaces_total"] == 1 and b[0]["auto"] is False
    assert len(b[0]["par_jour"]) == 30 and sum(j["rouge"] for j in b[0]["par_jour"]) == 2
    assert "password" not in json.dumps(b)


# ─── Option « filtrer automatiquement » ──────────────────────────────────────
def test_auto_desactive_par_defaut_et_garde_au_remplacement(X):
    p = ajout(X, proprio=None, auto=True)       # même demandé dans le corps : jamais à la déclaration
    assert p["auto"] is False
    assert X.regler_auto(p["id"], True)["auto"] is True
    r = X.ajouter({"id": p["id"], "remplacer": True, "profil": "ovh", "user": "alice@perso.fr", "password": SECRET},
                  "mail", "roundcube", Exec())
    assert r["auto"] is True
    audit = [json.loads(x) for x in (X._tmp / "audit.log").read_text().splitlines()]
    assert any(a["action"] == "mail_externe_auto" and a["actif"] is True for a in audit)


def test_minuterie_ignore_boites_non_activees_ou_suspendues(X):
    a = ajout(X, ext="a@perso.fr")                   # option non activée
    b = ajout(X, ext="b@perso.fr")
    c = ajout(X, ext="c@perso.fr")
    X.regler_auto(b["id"], True, "alice")
    X.regler_auto(c["id"], True, "alice")
    X.suspendre(c["id"], True)
    ex = Exec()
    r = X.relever_auto("mail", ex)
    assert list(r["resultats"]) == [b["id"]] and r["resultats"][b["id"]]["ok"] is True
    assert r["ignorees"][a["id"]] == "auto_desactive" and r["ignorees"][c["id"]] == "suspendue"
    assert len(ex.filtrages()) == 1


def test_minuterie_sans_boite_active_ne_touche_pas_le_conteneur(X):
    ajout(X)
    ex = Exec()
    assert X.relever_auto("mail", ex)["resultats"] == {} and ex.appels == []


def test_minuterie_respecte_attente_reconnexion_et_verrou(X):
    b = ajout(X, ext="b@perso.fr")
    X.regler_auto(b["id"], True)
    # Attente après échecs d'authentification : jamais forcée par la minuterie.
    X.ecrire_json(X.chemin_etat(b["id"]), {"prochain_essai": X.horodatage(X.maintenant() + dt.timedelta(hours=1))}, 0o600)
    assert X.relever_auto("mail", Exec())["ignorees"][b["id"]] == "attente_authentification"
    # Reconnexion Google requise.
    X.ecrire_json(X.chemin_etat(b["id"]), {"oauth_reconnexion": True}, 0o600)
    e = X.trouver(b["id"])
    e["auth"], e["oauth"] = "oauth", {"refresh_token": "r"}
    X.enregistrer(e)
    assert X.relever_auto("mail", Exec())["ignorees"][b["id"]] == "reconnexion_google"
    # Filtrage manuel en cours (verrou tenu) : la minuterie ne le double pas.
    X.ecrire_json(X.chemin_etat(b["id"]), {}, 0o600)
    e["auth"] = "mot_de_passe"
    X.enregistrer(e)
    fd = X.verrou(b["id"])
    try:
        ex = Exec()
        r = X.relever_auto("mail", ex)
        assert r["resultats"][b["id"]]["erreur"] == "filtrage_en_cours" and ex.filtrages() == []
    finally:
        X.lacher(fd)


def test_auto_libre_service_isolement_suspension_frein(X):
    p = ajout(X)
    with pytest.raises(X.Inconnue):
        X.regler_auto(p["id"], True, "bob")
    assert X.regler_auto(p["id"], True, "alice")["auto"] is True
    X.FREIN_GESTE_S = 60
    with pytest.raises(X.Frein):
        X.regler_auto(p["id"], False, "alice")
    X.FREIN_GESTE_S = 0
    X.suspendre(p["id"], True)
    with pytest.raises(ValueError):
        X.regler_auto(p["id"], False, "alice")


def test_mailctl_auto_et_run_auto(X):
    p = ajout(X)
    rc, d = mailctl(X, "auto", p["id"], "on", "--proprietaire", "alice")
    assert rc == 0 and d["auto"] is True
    rc, d = mailctl(X, "auto", p["id"], "on", "--proprietaire", "bob")
    assert rc == 5
    rc, _ = mailctl(X, "run-auto", "--proprietaire", "alice")     # jamais en libre-service
    assert rc == 1


# ─── API et page ─────────────────────────────────────────────────────────────
def _api_stats(chemin):
    import ast
    src = (PKG / "api" / "main.py").read_text(encoding="utf-8")
    fn = next(n for n in ast.parse(src).body if isinstance(n, ast.FunctionDef) and n.name == "_filtrage_stats")
    ns = {"json": json, "FILTRAGE_CACHE": str(chemin)}
    exec(compile(ast.Module(body=[fn], type_ignores=[]), "main.py", "exec"), ns)
    return ns["_filtrage_stats"]()


def test_route_lit_le_cache_seulement(F, tmp_path):
    src = (PKG / "api" / "main.py").read_text(encoding="utf-8")
    assert '@app.get("/filtrage/stats", dependencies=[Depends(require_jwt)])' in src
    bloc = src.split("def _filtrage_stats", 1)[1].split("@app.", 1)[0]
    assert "subprocess" not in bloc and "run_cmd" not in bloc and "mailctl" not in bloc   # jamais calculé à la requête
    assert _api_stats(tmp_path / "absent.json")["en_attente"] is True
    F.collecter("mail", Rspamd(stat(1)), SansExternes(), T0)
    F.collecter("mail", Rspamd(stat(2)), SansExternes(), T0 + dt.timedelta(minutes=15))
    d = _api_stats(F.CACHE)
    assert d["source"] == "cache" and isinstance(d["age_s"], int)
    Path(F.CACHE).write_text("{")
    assert _api_stats(F.CACHE)["source"] == "prec"


def test_routes_auto_gardees():
    src = (PKG / "api" / "routers" / "externes.py").read_text(encoding="utf-8")
    assert '@router.post("/externes/{ident}/auto", dependencies=[Depends(require_jwt)])' in src
    perso = src.split('@router.post("/mon-courrier/externes/{ident}/auto")', 1)[1].split("@router.", 1)[0]
    assert "Depends(require_personne)" in perso and "_mienne(" in perso and '"--proprietaire", p' in perso


def test_page_panneau_filtrage_isole():
    html = (PKG / "www" / "mail" / "index.html").read_text(encoding="utf-8")
    assert "lire('/filtrage/stats')" in html
    assert "sur('filtrage local', rendreFiltrageLocal)" in html and "sur('filtrage externes', rendreFiltrageExternes)" in html
    assert "data-ext-auto" in (PKG / "www" / "mail" / "externes.js").read_text(encoding="utf-8")
    assert "'/auto'" in (PKG / "www" / "mail" / "mon-courrier.html").read_text(encoding="utf-8")


def test_unites_et_postinst():
    deb = PKG / "debian"
    assert "mailctl externes run-auto" in (deb / "secubox-mail-externes-auto.service").read_text(encoding="utf-8")
    assert "OnUnitActiveSec=30min" in (deb / "secubox-mail-externes-auto.timer").read_text(encoding="utf-8")
    assert "mailctl filtrage-stats collecter" in (deb / "secubox-mail-filtrage-stats.service").read_text(encoding="utf-8")
    post = (deb / "postinst").read_text(encoding="utf-8")
    for t in ("secubox-mail-filtrage-stats.timer", "secubox-mail-externes-auto.timer"):
        assert f"systemctl enable --now {t}" in post and t in (deb / "rules").read_text(encoding="utf-8")
