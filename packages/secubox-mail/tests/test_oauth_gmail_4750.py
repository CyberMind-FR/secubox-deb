# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4750 — Gmail par OAuth2 : state à usage unique (rejoué, expiré, autre porteur), PKCE S256, invalid_grant sans
attente exponentielle, client non configuré, XOAUTH2 dans le relevé, envoi coupé sans mot de passe d'application,
aucun jeton dans les journaux ni dans les réponses. Aucun réseau : HTTP remplacé."""
import base64
import hashlib
import importlib.util
import json
import subprocess
import urllib.parse
from pathlib import Path

import pytest

PKG = Path(__file__).resolve().parents[1]
REFRESH, ACCES, CODE = "1//refresh-SECRET-jeton", "ya29.ACCES-SECRET", "4/0Acode-autorisation-xyz"
CLIENT_SECRET = "GOCSPX-secret-client-123"
REDIR = "https://admin.exemple.test/api/v1/mail/externes/oauth/callback"


def charger(nom, chemin):
    spec = importlib.util.spec_from_file_location(nom, chemin)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


class Google:
    """Faux Google : enregistre les appels, répond selon le scénario."""

    def __init__(self):
        self.appels, self.refresh_ko, self.compte = [], None, "moi@gmail.com"

    def __call__(self, url, donnees=None, jeton=None):
        self.appels.append((url, dict(donnees or {}), jeton))
        if url.endswith("/token") and donnees["grant_type"] == "authorization_code":
            return 200, {"access_token": ACCES, "refresh_token": REFRESH, "expires_in": 3599,
                         "scope": "https://mail.google.com/", "token_type": "Bearer"}
        if url.endswith("/token"):
            if self.refresh_ko:
                return 400, {"error": self.refresh_ko}
            return 200, {"access_token": ACCES, "expires_in": 3599}
        if "gmail.googleapis.com" in url:
            return 200, {"emailAddress": self.compte}
        if url.endswith("/revoke"):
            return 200, {}
        return 404, {}


@pytest.fixture
def X(tmp_path, monkeypatch):
    monkeypatch.setenv("SECUBOX_MAIL_EXTERNES_SECRETS", str(tmp_path / "secrets"))
    monkeypatch.setenv("SECUBOX_MAIL_EXTERNES_ETAT", str(tmp_path / "etat"))
    monkeypatch.setenv("SECUBOX_AUDIT_LOG", str(tmp_path / "audit.log"))
    monkeypatch.setenv("CONFIG_FILE", str(tmp_path / "absent.toml"))
    monkeypatch.setenv("TEMPLATES_DIR", str(PKG / "templates"))
    monkeypatch.setenv("SECUBOX_MAIL_ETAT", str(tmp_path / "arc"))
    m = charger("externes", PKG / "lib" / "mail" / "externes.py")
    m.comptes_lies = lambda u: type("Tout", (), {"__contains__": lambda self, x: True})()
    m.RESOLVEUR = lambda n: ["142.250.1.1"]
    o = charger("oauth_google", PKG / "lib" / "mail" / "oauth_google.py")
    m._OAUTH = o
    monkeypatch.setattr(o, "CLIENT", str(tmp_path / "google-oauth.toml"))
    m._g = Google()
    monkeypatch.setattr(o, "HTTP", m._g)
    m._o, m._tmp = o, tmp_path
    return m


def poser_client(X):
    X._o.poser_client({"client_id": "123-abc.apps.googleusercontent.com", "client_secret": CLIENT_SECRET,
                       "redirect_uri": REDIR})


class Exec:
    def __init__(self, sortie=None):
        self.appels, self.sortie = [], sortie or {"ok": True}

    def __call__(self, ct, *cmd, entree=None, timeout=120):
        self.appels.append((ct, cmd, entree))
        out = "/var/lib/roundcube/db.sqlite\n" if "grep -ho" in " ".join(cmd) else ""
        if "python3" in cmd:
            out = json.dumps(self.sortie) + "\n"
        return subprocess.CompletedProcess(cmd, 0, out, "")


def boite_oauth(X, proprio="u-1"):
    ex = Exec()
    p = X.ajouter({"profil": "gmail", "auth": "oauth", "user": "moi@gmail.com", "proprietaire": proprio}, "mail",
                  "roundcube", ex)
    return p


def state_de(url):
    return urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)["state"][0]


def connecter(X, p, porteur="pers-1"):
    d = X.oauth_debut(p["id"], porteur, "personne", proprio=p["proprietaire"])
    return X.oauth_fin({"state": state_de(d["url"]), "code": CODE, "porteur": porteur, "lien": d["lien"]})


def tout_le_texte(X):
    """Journal d'audit + toutes les vues publiques : là où un jeton ne doit jamais paraître."""
    return (X._tmp / "audit.log").read_text() + json.dumps(X.lister())


# ─── Client ──────────────────────────────────────────────────────────────────
def test_client_non_configure(X):
    with pytest.raises(X._o.NonConfigure, match="client OAuth Google non configuré"):
        boite_oauth(X)
    assert X.lister()["oauth"] == {"configure": False}
    poser_client(X)
    p = boite_oauth(X)
    X._o.retirer_client()
    with pytest.raises(X._o.NonConfigure):
        X.oauth_debut(p["id"], "pers-1", "personne", proprio="u-1")


def test_client_pose_0600_secret_jamais_rendu(X):
    poser_client(X)
    f = X._tmp / "google-oauth.toml"
    assert oct(f.stat().st_mode & 0o777) == "0o600" and CLIENT_SECRET in f.read_text()
    st = X._o.statut()
    assert st["configure"] and CLIENT_SECRET not in json.dumps(st) and CLIENT_SECRET not in json.dumps(X.lister())
    with pytest.raises(ValueError):
        X._o.poser_client({"client_id": "x", "client_secret": CLIENT_SECRET, "redirect_uri": REDIR})
    with pytest.raises(ValueError):       # redirection ailleurs que la route de rappel en https
        X._o.poser_client({"client_id": "1-a.apps.googleusercontent.com", "client_secret": CLIENT_SECRET,
                           "redirect_uri": "http://admin.exemple.test/api/v1/mail/externes/oauth/callback"})


def test_oauth_gmail_seulement(X):
    poser_client(X)
    with pytest.raises(ValueError, match="Gmail seulement"):
        X.ajouter({"profil": "ovh", "auth": "oauth", "user": "a@b.fr"}, "mail", "roundcube", Exec())


# ─── URL d'autorisation ──────────────────────────────────────────────────────
def test_url_pkce_s256_et_parametres(X):
    poser_client(X)
    p = boite_oauth(X)
    r = X.oauth_debut(p["id"], "pers-1", "personne", proprio="u-1")
    q = urllib.parse.parse_qs(urllib.parse.urlsplit(r["url"]).query)
    assert r["url"].startswith("https://accounts.google.com/o/oauth2/v2/auth?")
    assert q["scope"] == ["https://mail.google.com/"] and q["access_type"] == ["offline"] and q["prompt"] == ["consent"]
    assert q["login_hint"] == ["moi@gmail.com"] and q["code_challenge_method"] == ["S256"]
    assert q["redirect_uri"] == [REDIR] and CLIENT_SECRET not in r["url"]
    # State gardé seulement sous son empreinte ; le vérificateur PKCE correspond au défi envoyé.
    fichiers = list((X._tmp / "etat" / "oauth").glob("*.json"))
    assert len(fichiers) == 1 and fichiers[0].stem == hashlib.sha256(q["state"][0].encode()).hexdigest()
    assert oct(fichiers[0].stat().st_mode & 0o777) == "0o600"
    verif = json.loads(fichiers[0].read_text())["verificateur"]
    assert q["state"][0] not in fichiers[0].read_text()
    assert q["code_challenge"][0] == base64.urlsafe_b64encode(hashlib.sha256(verif.encode()).digest()).rstrip(b"=").decode()


def test_debut_boite_d_autrui_inconnue(X):
    poser_client(X)
    p = boite_oauth(X, "u-1")
    with pytest.raises(X.Inconnue):
        X.oauth_debut(p["id"], "pers-2", "personne", proprio="u-2")


def test_trop_de_flux_par_porteur(X):
    poser_client(X)
    p = X.ajouter({"profil": "gmail", "auth": "oauth", "user": "moi@gmail.com"}, "mail", "roundcube", Exec())
    for _ in range(X._o.MAX_STATES_PORTEUR):
        X.oauth_debut(p["id"], "adm", "admin")
    with pytest.raises(ValueError, match="trop de connexions"):
        X.oauth_debut(p["id"], "adm", "admin")


# ─── Retour de Google ────────────────────────────────────────────────────────
def test_connexion_refresh_token_garde_0600(X):
    poser_client(X)
    p = boite_oauth(X)
    r = connecter(X, p)
    assert r == {"ok": True, "retour": "personne", "id": p["id"]}
    f = X._tmp / "secrets" / "u-1" / (p["id"] + ".json")
    assert oct(f.stat().st_mode & 0o777) == "0o600" and json.loads(f.read_text())["oauth"]["refresh_token"] == REFRESH
    echange = [a for a in X._g.appels if a[1].get("grant_type") == "authorization_code"][0][1]
    assert echange["code"] == CODE and echange["code_verifier"] and echange["redirect_uri"] == REDIR
    vue = [e for e in X.lister()["externes"] if e["id"] == p["id"]][0]
    assert vue["auth"] == "oauth" and vue["oauth_connecte"] is True and vue["oauth_reconnexion"] is False
    assert "mail_externe_oauth_connexion" in (X._tmp / "audit.log").read_text()


def test_state_rejoue(X):
    poser_client(X)
    p = boite_oauth(X)
    d = X.oauth_debut(p["id"], "pers-1", "personne", proprio="u-1")
    s = state_de(d["url"])
    assert X.oauth_fin({"state": s, "code": CODE, "porteur": "pers-1", "lien": d["lien"]})["ok"] is True
    r = X.oauth_fin({"state": s, "code": CODE, "porteur": "pers-1", "lien": d["lien"]})
    assert r["ok"] is False and r["motif"] == "state_inconnu_ou_rejoue"


def test_state_rejoue_meme_apres_echec(X):
    """Consommé AVANT les contrôles : un state refusé (autre porteur) ne peut pas être retenté par le bon."""
    poser_client(X)
    p = boite_oauth(X)
    d = X.oauth_debut(p["id"], "pers-1", "personne", proprio="u-1")
    s = state_de(d["url"])
    assert X.oauth_fin({"state": s, "code": CODE, "porteur": "intrus", "lien": d["lien"]})["motif"] == "autre_porteur"
    assert X.oauth_fin({"state": s, "code": CODE, "porteur": "pers-1", "lien": d["lien"]})["motif"] == "state_inconnu_ou_rejoue"
    assert not any(a[1].get("grant_type") == "authorization_code" for a in X._g.appels)    # aucun code échangé


def test_state_expire(X, monkeypatch):
    poser_client(X)
    p = boite_oauth(X)
    d = X.oauth_debut(p["id"], "pers-1", "personne", proprio="u-1")
    s = state_de(d["url"])
    vrai = X._o.time.time
    monkeypatch.setattr(X._o.time, "time", lambda: vrai() + X._o.TTL_STATE_S + 1)
    r = X.oauth_fin({"state": s, "code": CODE, "porteur": "pers-1", "lien": d["lien"]})
    assert r["ok"] is False and r["motif"] in ("state_expire", "state_inconnu_ou_rejoue")
    assert not any(a[1].get("grant_type") == "authorization_code" for a in X._g.appels)


def test_state_d_un_autre_porteur(X):
    poser_client(X)
    p = boite_oauth(X)
    d = X.oauth_debut(p["id"], "pers-1", "personne", proprio="u-1")
    s = state_de(d["url"])
    r = X.oauth_fin({"state": s, "code": CODE, "porteur": "pers-2", "lien": d["lien"]})
    assert r["ok"] is False and r["motif"] == "autre_porteur"
    assert "refresh_token" not in json.dumps(X.trouver(p["id"]))


def test_state_forge_ou_inconnu(X):
    poser_client(X)
    assert X.oauth_fin({"state": "a" * 43, "code": CODE})["motif"] == "state_inconnu_ou_rejoue"
    assert X.oauth_fin({"state": "../../x", "code": CODE})["motif"] == "state_invalide"


def test_autre_compte_google_refuse_et_revoque(X):
    poser_client(X)
    p = boite_oauth(X)
    X._g.compte = "autre@gmail.com"
    r = connecter(X, p)
    assert r["ok"] is False and r["motif"] == "autre_compte_google"
    assert any(a[0].endswith("/revoke") for a in X._g.appels)
    assert not (X.trouver(p["id"]).get("oauth") or {}).get("refresh_token")


def test_refus_utilisateur_chez_google(X):
    poser_client(X)
    p = boite_oauth(X)
    d = X.oauth_debut(p["id"], "pers-1", "personne", proprio="u-1")
    s = state_de(d["url"])
    assert X.oauth_fin({"state": s, "error": "access_denied", "porteur": "pers-1", "lien": d["lien"]})["motif"] == "refus_google"


# ─── Relevé : XOAUTH2, invalid_grant ─────────────────────────────────────────
def test_releve_xoauth2_jeton_en_cache_sans_mot_de_passe(X):
    poser_client(X)
    p = boite_oauth(X)
    connecter(X, p)
    ex = Exec()
    X.relever("mail", p["id"], executer=ex)
    X.relever("mail", p["id"], executer=ex)
    reqs = [json.loads(e) for _c, cmd, e in ex.appels if "python3" in cmd]
    assert reqs[0]["imap"]["oauth"] == ACCES and "password" not in reqs[0]["imap"]
    rafraichis = [a for a in X._g.appels if a[1].get("grant_type") == "refresh_token"]
    assert len(rafraichis) == 1                         # deuxième filtrage : jeton pris en mémoire
    for _c, cmd, _e in ex.appels:
        assert all(ACCES not in str(a) and REFRESH not in str(a) for a in cmd)


def test_invalid_grant_reconnexion_sans_backoff(X):
    poser_client(X)
    p = boite_oauth(X)
    connecter(X, p)
    X._g.refresh_ko = "invalid_grant"
    ex = Exec()
    r = X.relever("mail", p["id"], executer=ex)[p["id"]]
    assert r == {"ok": False, "erreur": "reconnexion_google"}
    assert not [c for c in ex.appels if "python3" in c[1]]        # aucune connexion IMAP tentée
    etat = json.loads((X._tmp / "etat" / (p["id"] + ".json")).read_text())
    assert etat["oauth_reconnexion"] is True and not etat.get("prochain_essai") and not etat.get("echecs_auth")
    vue = [e for e in X.lister()["externes"] if e["id"] == p["id"]][0]
    assert vue["oauth_reconnexion"] is True
    # Reconnexion : l'état est levé.
    X._g.refresh_ko = None
    X._o._CACHE.clear()
    assert connecter(X, p)["ok"] is True
    assert [e for e in X.lister()["externes"] if e["id"] == p["id"]][0]["oauth_reconnexion"] is False


def test_imap_refuse_le_jeton_reconnexion_sans_backoff(X):
    poser_client(X)
    p = boite_oauth(X)
    connecter(X, p)
    r = X.relever("mail", p["id"], executer=Exec({"ok": False, "erreur": "authentification", "auth_echec": True}))
    assert r[p["id"]]["erreur"] == "reconnexion_google"
    etat = json.loads((X._tmp / "etat" / (p["id"] + ".json")).read_text())
    assert etat["oauth_reconnexion"] is True and not etat.get("prochain_essai")


def test_boite_oauth_non_connectee(X):
    poser_client(X)
    p = boite_oauth(X)
    assert X.relever("mail", p["id"], executer=Exec())[p["id"]]["erreur"] == "oauth_a_connecter"


def test_revocation_auditee(X):
    poser_client(X)
    p = boite_oauth(X)
    connecter(X, p)
    v = X.oauth_revoquer(p["id"], "u-1")
    assert v["oauth_connecte"] is False and any(a[0].endswith("/revoke") for a in X._g.appels)
    assert "mail_externe_oauth_revocation" in (X._tmp / "audit.log").read_text()


def test_retrait_revoque_chez_google(X):
    poser_client(X)
    p = boite_oauth(X)
    connecter(X, p)
    X.retirer(p["id"], "mail", "roundcube", Exec())
    assert any(a[0].endswith("/revoke") and a[1]["token"] == REFRESH for a in X._g.appels)


# ─── Envoi, fuites ───────────────────────────────────────────────────────────
def test_envoi_coupe_sans_mot_de_passe_d_application(X):
    poser_client(X)
    p = X.ajouter({"profil": "gmail", "auth": "oauth", "user": "moi@gmail.com", "local_user": "moi@secubox.in",
                   "envoi": True}, "mail", "roundcube", Exec())
    assert p["envoi"] is False and "mot de passe d'application" in p["envoi_motif"]
    cartes = X.generer_postfix(X.entrees())
    assert "moi@gmail.com" not in "".join(cartes.values())
    # Avec un mot de passe d'application : envoi gardé (Postfix), lecture par OAuth.
    q = X.ajouter({"profil": "gmail", "auth": "oauth", "user": "toi@gmail.com", "local_user": "toi@secubox.in",
                   "password": "abcd efgh ijkl mnop".replace(" ", "")}, "mail", "roundcube", Exec())
    assert q["envoi"] is True and q["envoi_motif"] is None


def test_jeton_jamais_dans_journaux_ni_reponses(X):
    poser_client(X)
    p = boite_oauth(X)
    connecter(X, p)
    X.relever("mail", p["id"], executer=Exec())
    X._g.refresh_ko = "invalid_grant"
    X._o._CACHE.clear()
    X.relever("mail", p["id"], executer=Exec())
    X.oauth_revoquer(p["id"])
    texte = tout_le_texte(X)
    for secret in (REFRESH, ACCES, CODE, CLIENT_SECRET):
        assert secret not in texte
    etat = (X._tmp / "etat" / (p["id"] + ".json")).read_text()
    assert REFRESH not in etat and ACCES not in etat


def test_mailctl_sortie_sans_jeton(X, capsys, monkeypatch):
    poser_client(X)
    p = boite_oauth(X)
    connecter(X, p)
    for args in (["list"], ["etat", p["id"]], ["oauth-client", "--statut"]):
        assert X.main(args) == 0
    out = capsys.readouterr().out
    for secret in (REFRESH, ACCES, CLIENT_SECRET):
        assert secret not in out


def test_mailctl_non_configure_code_8(X, capsys, monkeypatch):
    monkeypatch.setattr("sys.stdin", __import__("io").StringIO(json.dumps(
        {"profil": "gmail", "auth": "oauth", "user": "moi@gmail.com"})))
    assert X.main(["add"]) == 8
    assert json.loads(capsys.readouterr().out)["error"] == "client OAuth Google non configuré"


# ─── Relevé côté conteneur : XOAUTH2 ─────────────────────────────────────────
def test_releve_authentifie_xoauth2():
    R = charger("externes_releve", PKG / "lib" / "mail" / "externes_releve.py")
    src = (PKG / "lib" / "mail" / "externes_releve.py").read_text()
    assert 'm.authenticate("XOAUTH2"' in src and "auth=Bearer" in src
    assert R is not None


# ─── API ─────────────────────────────────────────────────────────────────────
def test_api_routes_et_rappel_sans_jwt_justifie():
    api = (PKG / "api" / "routers" / "externes.py").read_text()
    assert '@router.post("/externes/{ident}/oauth", dependencies=[Depends(require_jwt)])' in api
    assert '@router.post("/externes/{ident}/oauth/revoquer", dependencies=[Depends(require_jwt)])' in api
    assert '@router.post("/mon-courrier/externes/{ident}/oauth")' in api and "require_personne" in api
    assert '@router.get("/externes/oauth/callback")' in api and "RULES-CODE § 3, exception" in api
    # Retour vers une page FIXE ; ni code ni state dans l'URL de retour.
    assert 'RETOURS = {"admin": "/mail/", "personne": "/mail/mon-courrier.html"}' in api
    assert "8: 503" in api
    regles = (PKG.parents[1] / ".claude" / "RULES-CODE.md").read_text()
    assert "/api/v1/mail/externes/oauth/callback" in regles


# ─── Relecture sécurité (#4751) ──────────────────────────────────────────────
def test_url_transmise_a_un_tiers_sans_cookie_refusee(X):
    """Fixation : A déclare le Gmail de B et lui envoie l'URL ; sans le cookie du navigateur de A, rien n'est gardé."""
    poser_client(X)
    p = boite_oauth(X)
    d = X.oauth_debut(p["id"], "pers-1", "personne", proprio="u-1")
    assert "lien" in d and d["lien"] not in d["url"]
    r = X.oauth_fin({"state": state_de(d["url"]), "code": CODE, "porteur": "pers-1"})
    assert r["ok"] is False and r["motif"] == "navigateur_inconnu"
    r = X.oauth_fin({"state": state_de(X.oauth_debut(p["id"], "pers-1", "personne", proprio="u-1")["url"]),
                     "code": CODE, "porteur": "pers-1", "lien": "x" * 43})
    assert r["motif"] == "navigateur_inconnu"
    assert not any(a[1].get("grant_type") == "authorization_code" for a in X._g.appels)
    st = (X._tmp / "etat" / "oauth")
    assert all(d["lien"] not in f.read_text() for f in st.glob("*.json"))      # seule l'empreinte est gardée


def test_libre_service_exige_la_session_du_proprietaire(X):
    poser_client(X)
    p = boite_oauth(X)
    d = X.oauth_debut(p["id"], "pers-1", "personne", proprio="u-1")
    r = X.oauth_fin({"state": state_de(d["url"]), "code": CODE, "lien": d["lien"]})     # aucune session au retour
    assert r["ok"] is False and r["motif"] == "session_requise"


def test_admin_sans_session_mais_avec_cookie(X):
    poser_client(X)
    p = X.ajouter({"profil": "gmail", "auth": "oauth", "user": "moi@gmail.com"}, "mail", "roundcube", Exec())
    d = X.oauth_debut(p["id"], "admin", "admin")
    assert X.oauth_fin({"state": state_de(d["url"]), "code": CODE, "lien": d["lien"]})["ok"] is True


def test_remplacement_autre_adresse_revoque(X):
    poser_client(X)
    p = X.ajouter({"profil": "gmail", "auth": "oauth", "user": "moi@gmail.com"}, "mail", "roundcube", Exec())
    d = X.oauth_debut(p["id"], "admin", "admin")
    X.oauth_fin({"state": state_de(d["url"]), "code": CODE, "lien": d["lien"]})
    # Même adresse, toujours OAuth : connexion gardée.
    X.ajouter({"id": p["id"], "remplacer": True, "profil": "gmail", "auth": "oauth", "user": "moi@gmail.com"},
              "mail", "roundcube", Exec())
    assert X.trouver(p["id"])["oauth"]["refresh_token"] == REFRESH
    assert not any(a[0].endswith("/revoke") for a in X._g.appels)
    # Autre adresse : révoqué puis vidé.
    X.ajouter({"id": p["id"], "remplacer": True, "profil": "gmail", "auth": "oauth", "user": "autre@gmail.com"},
              "mail", "roundcube", Exec())
    assert not X.trouver(p["id"]).get("oauth") and any(a[0].endswith("/revoke") for a in X._g.appels)


def test_passage_au_mot_de_passe_revoque(X):
    poser_client(X)
    p = X.ajouter({"profil": "gmail", "auth": "oauth", "user": "moi@gmail.com"}, "mail", "roundcube", Exec())
    d = X.oauth_debut(p["id"], "admin", "admin")
    X.oauth_fin({"state": state_de(d["url"]), "code": CODE, "lien": d["lien"]})
    X.ajouter({"id": p["id"], "remplacer": True, "profil": "gmail", "user": "moi@gmail.com", "password": "motdepasseapp"},
              "mail", "roundcube", Exec())
    assert not X.trouver(p["id"]).get("oauth") and any(a[1].get("token") == REFRESH for a in X._g.appels)


def test_profil_illisible_revoque(X):
    poser_client(X)
    p = boite_oauth(X)
    vrai = X._g.__call__

    def sans_profil(url, donnees=None, jeton=None):
        return (500, {}) if "gmail.googleapis.com" in url else vrai(url, donnees, jeton)
    X._o.HTTP = sans_profil
    X._g.appels.clear()
    r = connecter(X, p)
    assert r["motif"] == "profil_illisible" and any(a[1].get("token") == REFRESH for a in X._g.appels)


def test_places_de_flux_reservees_a_l_administrateur(X, monkeypatch):
    poser_client(X)
    monkeypatch.setattr(X._o, "MAX_STATES", 6)
    monkeypatch.setattr(X._o, "RESERVE_ADMIN", 2)
    monkeypatch.setattr(X, "FREIN_GESTE_S", 0)
    ps = [X.ajouter({"profil": "gmail", "auth": "oauth", "user": f"p{k}@gmail.com", "proprietaire": f"u-{k}"},
                    "mail", "roundcube", Exec()) for k in range(5)]
    for k in range(4):
        X.oauth_debut(ps[k]["id"], f"pers-{k}", "personne", proprio=f"u-{k}")
    with pytest.raises(ValueError, match="trop de connexions"):
        X.oauth_debut(ps[4]["id"], "pers-4", "personne", proprio="u-4")
    a = X.ajouter({"profil": "gmail", "auth": "oauth", "user": "adm@gmail.com"}, "mail", "roundcube", Exec())
    assert X.oauth_debut(a["id"], "admin", "admin")["url"]


def test_limite_par_proprietaire(X):
    poser_client(X)
    p = boite_oauth(X)
    for k in range(X._o.MAX_STATES_PROPRIO):
        X.oauth_debut(p["id"], f"porteur-{k}", "personne", proprio="u-1")
    with pytest.raises(ValueError, match="trop de connexions"):
        X.oauth_debut(p["id"], "porteur-x", "personne", proprio="u-1")


def test_client_ecrit_par_o_excl_et_fsync():
    src = (PKG / "lib" / "mail" / "oauth_google.py").read_text()
    pose = src.split("def poser_client")[1].split("def retirer_client")[0]
    assert "O_EXCL" in pose and pose.count("os.fsync") >= 2


def test_api_cookie_lien_et_session():
    api = (PKG / "api" / "routers" / "externes.py").read_text()
    assert 'COOKIE_LIEN = "sbx_oauth_lien"' in api and 'path="/api/v1/mail/externes/oauth/"' in api
    assert "httponly=True" in api and "secure=True" in api and 'samesite="lax"' in api
    assert "_auth._validate_token" not in api and "session_illisible" in api
