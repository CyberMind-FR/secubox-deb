# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4729 — boîtes externes filtrées : relève par UID, déduplication, Gmail, plafonds, attente, secrets, Postfix."""
import importlib.util
import json
import subprocess
from pathlib import Path

import pytest

PKG = Path(__file__).resolve().parents[1]


def charger(nom, chemin):
    spec = importlib.util.spec_from_file_location(nom, chemin)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


R = charger("externes_releve", PKG / "lib" / "mail" / "externes_releve.py")
SECRET = "S3cr3t-Mot!de:passe"


def msg(mid, corps="bonjour", extra=""):
    return (f"Return-Path: <a@ext.test>\r\nReceived: from mx (mx [10.0.0.1]) by x\r\nReceived: from h (h [80.67.169.12])\r\n"
            f"\tby mx.fournisseur\r\nX-SBX-Couleur: vert; raison=forge\r\n X-suite\r\nMessage-ID: <{mid}@t>\r\nFrom: a@ext.test\r\n"
            f"{extra}Subject: s\r\n\r\n{corps}\r\n").encode()


class FauxImap:
    """Serveur IMAP simulé : dossiers {nom: (uidvalidity, {uid: message})}, rien n'est jamais modifié."""

    def __init__(self, dossiers, lignes=None, auth_ok=True):
        self.d, self.lignes, self.auth_ok, self.cur, self.lu, self.ordres = dossiers, lignes or [], auth_ok, None, [], []

    def login(self, u, p):
        if not self.auth_ok:
            raise R.imaplib.IMAP4.error("AUTHENTICATIONFAILED")
        return "OK", [b""]

    def list(self):
        return "OK", self.lignes

    def select(self, nom, readonly=False):
        assert readonly, "EXAMINE obligatoire"
        self.cur = nom.strip('"')
        return ("OK", [b"1"]) if self.cur in self.d else ("NO", [b""])

    def response(self, code):
        return code, [str(self.d[self.cur][0]).encode()]

    def uid(self, cmd, *a):
        self.ordres.append((cmd, a))
        uv, msgs = self.d[self.cur]
        if cmd == "SEARCH":
            if a[1].startswith("UID "):
                bas = int(a[1].split()[1].split(":")[0])
                u = [x for x in msgs if x >= bas] or [max(msgs)] if msgs else []
            else:
                u = list(msgs)
            return "OK", [" ".join(map(str, sorted(u))).encode()]
        uid = int(a[0])
        if a[1] == "(RFC822.SIZE)":
            return "OK", [f"1 (UID {uid} RFC822.SIZE {len(msgs[uid])})".encode()]
        assert "PEEK" in a[1], "BODY.PEEK obligatoire"
        self.lu.append((self.cur, uid))
        return "OK", [(f"1 (UID {uid} BODY[]".encode(), msgs[uid]), b")"]

    def logout(self):
        pass


def releve(serveur, etat=None, plafonds=None, envoyes=False, livrer=None, analyser=None):
    livres, deposes = [], []
    req = {"boite": "moi@secubox.in", "id": "abcdef0123456789", "imap": {"host": "h", "port": 993, "user": "u", "password": SECRET},
           "dossiers": {"envoyes": envoyes}, "etat": etat or {}, "plafonds": plafonds or {}}
    rep = {"milter": {"add_headers": {"X-SBX-Couleur": {"value": "bleu; raison=dmarc_aligne", "order": 1}, "X-SBX-Score": "0.10"}}}
    r = R.Releve(req, imap_fabrique=lambda *a: serveur, analyser_fn=analyser or (lambda b, bo, d: rep),
                 livrer_fn=livrer or (lambda b, bo, e, d: livres.append(b)), deposer_fn=lambda b, bo, d: deposes.append(b))
    return r, livres, deposes


def test_premier_passage_puis_seulement_les_nouveaux():
    s = FauxImap({"INBOX": (7, {1: msg(1), 2: msg(2)})})
    r, livres, _ = releve(s)
    out = r.executer()
    assert out["importes"] == 2 and out["etat"]["dossiers"]["INBOX"] == {"uidvalidity": 7, "dernier_uid": 2}
    s.d["INBOX"][1][3] = msg(3)
    r2, livres2, _ = releve(s, etat=out["etat"])
    out2 = r2.executer()
    assert out2["importes"] == 1 and out2["etat"]["dossiers"]["INBOX"]["dernier_uid"] == 3
    # `UID n:*` renvoie toujours le dernier : jamais relivré
    r3, livres3, _ = releve(s, etat=out2["etat"])
    assert r3.executer()["importes"] == 0 and not livres3


def test_uidvalidity_change_rebase_sans_doublon():
    s = FauxImap({"INBOX": (7, {1: msg(1), 2: msg(2)})})
    out = releve(s)[0].executer()
    s.d["INBOX"] = (8, {10: msg(1), 11: msg(2), 12: msg(9)})
    r, livres, _ = releve(s, etat=out["etat"])
    o = r.executer()
    assert o["importes"] == 1 and o["doublons"] == 2 and o["etat"]["dossiers"]["INBOX"] == {"uidvalidity": 8, "dernier_uid": 12}


def test_entetes_sbx_retires_couleur_ajoutee_et_marque_externe():
    s = FauxImap({"INBOX": (1, {1: msg(1)})})
    r, livres, _ = releve(s)
    o = r.executer()
    m = livres[0]
    assert b"raison=forge" not in m and b"X-suite" not in m
    assert m.startswith(b"X-SBX-Externe: abcdef0123456789\r\n") and b"X-SBX-Couleur: bleu; raison=dmarc_aligne" in m
    assert o["couleurs"] == {"bleu": 1}


def test_ip_origine_premiere_publique_et_enveloppe():
    assert R.ip_origine(msg(1)) == "80.67.169.12"
    assert R.expediteur_enveloppe(msg(1)) == "a@ext.test"


def test_gmail_jamais_tous_les_messages_ni_libelles():
    lignes = [b'(\\HasNoChildren) "/" "INBOX"', b'(\\All \\HasNoChildren) "/" "[Gmail]/Tous les messages"',
              b'(\\HasNoChildren) "/" "Perso"', b'(\\HasNoChildren \\Sent) "/" "[Gmail]/Messages envoy&AOk-s"',
              b'(\\Important) "/" "[Gmail]/Important"']
    assert R.choisir_dossiers(lignes, True) == [("INBOX", "reception"), ("[Gmail]/Messages envoy&AOk-s", "envoyes")]
    assert R.choisir_dossiers(lignes, False) == [("INBOX", "reception")]
    assert R.choisir_dossiers([b'(\\All \\Sent) "/" "x"'], True) == [("INBOX", "reception")]


def test_envoyes_deposes_sans_filtrage():
    s = FauxImap({"INBOX": (1, {}), "Sent": (2, {5: msg(5)})}, lignes=[b'(\\Sent) "/" "Sent"'])
    r, livres, deposes = releve(s, envoyes=True)
    o = r.executer()
    assert o["envoyes"] == 1 and not livres and deposes and b"raison=forge" in deposes[0]


def test_plafonds_taille_et_nombre():
    gros = msg(1, corps="x" * 5000)
    s = FauxImap({"INBOX": (1, {1: gros, 2: msg(2), 3: msg(3), 4: msg(4)})})
    r, livres, _ = releve(s, plafonds={"taille_max": 1000, "max_passe": 2})
    o = r.executer()
    assert o["ignores_taille"] == 1 and o["importes"] == 2 and o["reste"] is True
    assert o["etat"]["dossiers"]["INBOX"]["dernier_uid"] == 3
    assert (s.cur, 1) not in s.lu                         # le gros message n'est jamais téléchargé


def test_echec_livraison_ne_fait_pas_avancer_uid():
    s = FauxImap({"INBOX": (1, {1: msg(1), 2: msg(2)})})
    n = []

    def livrer(b, bo, e, d):
        n.append(1)
        if len(n) == 2:
            raise R.ErreurReleve("livraison_lmtp")
    r, _, _ = releve(s, livrer=livrer)
    with pytest.raises(R.ErreurReleve):
        r.executer()
    assert r.etat["dossiers"]["INBOX"]["dernier_uid"] == 1


def test_echec_authentification_signale_sans_secret(capsys, monkeypatch):
    s = FauxImap({"INBOX": (1, {})}, auth_ok=False)
    monkeypatch.setattr(R.sys, "stdin", __import__("io").StringIO(json.dumps(
        {"boite": "moi@secubox.in", "imap": {"host": "h", "password": SECRET}})))
    monkeypatch.setattr(R.Releve, "_imap", lambda self, *a: s)
    assert R.main() == 1
    out = capsys.readouterr()
    d = json.loads(out.out)
    assert d["auth_echec"] is True and d["erreur"] == "authentification"
    assert SECRET not in out.out and SECRET not in out.err


# ─── Côté hôte ───────────────────────────────────────────────────────────────
@pytest.fixture
def X(tmp_path, monkeypatch):
    monkeypatch.setenv("SECUBOX_MAIL_EXTERNES_SECRETS", str(tmp_path / "secrets"))
    monkeypatch.setenv("SECUBOX_MAIL_EXTERNES_ETAT", str(tmp_path / "etat"))
    monkeypatch.setenv("SECUBOX_AUDIT_LOG", str(tmp_path / "audit.log"))
    monkeypatch.setenv("CONFIG_FILE", str(tmp_path / "absent.toml"))
    monkeypatch.setenv("TEMPLATES_DIR", str(PKG / "templates"))
    m = charger("externes", PKG / "lib" / "mail" / "externes.py")
    m._tmp = tmp_path
    return m


class Exec:
    def __init__(self, echoue=None):
        self.appels, self.echoue = [], echoue or (lambda cmd: False)

    def __call__(self, ct, *cmd, entree=None, timeout=120):
        self.appels.append((ct, cmd, entree))
        rc = 1 if self.echoue(cmd) else 0
        out = "/var/lib/roundcube/db.sqlite\n" if "grep -ho" in " ".join(cmd) else ""
        return subprocess.CompletedProcess(cmd, rc, out, "")


def ajout(X, ex, **k):
    b = {"local_user": "moi@secubox.in", "profil": "ovh", "user": "moi@perso.fr", "password": SECRET} | k
    return X.ajouter(b, "mail", "roundcube", ex)


def test_ajout_secret_0600_et_aucun_secret_en_argv_ni_audit(X):
    ex = Exec()
    p = ajout(X, ex)
    f = X._tmp / "secrets" / "moi@secubox.in.json"
    assert oct(f.stat().st_mode & 0o777) == "0o600" and json.loads(f.read_text())["password"] == SECRET
    assert "password" not in p and p["host"] == "ssl0.ovh.net" and p["smtp_port"] == 465
    for _ct, cmd, _e in ex.appels:
        assert all(SECRET not in str(a) for a in cmd)
    assert SECRET not in (X._tmp / "audit.log").read_text()
    assert SECRET not in json.dumps(X.lister())
    req = X.requete(json.loads(f.read_text()), {})
    assert req["imap"]["password"] == SECRET                # seulement sur stdin du relevé


def test_cartes_postfix_et_reglages(X):
    ex = Exec()
    ajout(X, ex)
    cartes = X.generer_postfix(X.entrees())
    assert cartes[X.PF_TRANSPORT] == "moi@perso.fr FILTER sbxext:[ssl0.ovh.net]:465\n"
    assert cartes[X.PF_SASL] == f"moi@perso.fr moi@perso.fr:{SECRET}\n"
    assert cartes[X.PF_LOGIN] == "moi@perso.fr moi@secubox.in\n"
    ecrits = [(c[3], c[4], e) for _ct, c, e in ex.appels if c[:2] == ("sh", "-c") and len(c) > 4 and c[3].startswith("/etc/postfix")]
    assert all(mode == "0600" for _ch, mode, _e in ecrits)
    cmds = [" ".join(c) for c in X.commandes_postconf()]
    assert "postconf -P sbxext/unix/smtp_tls_wrappermode=yes" in cmds
    assert ("postconf -P submission/inet/smtpd_sender_restrictions=reject_known_sender_login_mismatch,"
            "check_sender_access,hash:/etc/postfix/sbx-externes/transport") in cmds
    # Port 25 : seuls les clients de mynetworks entrent dans la classe ; jamais un refus global de l'entrant.
    assert "postconf -e smtpd_restriction_classes=sbx_externe_proprio" in cmds
    assert "postconf -e sbx_externe_proprio=reject_known_sender_login_mismatch" in cmds
    assert not any(c.startswith("postconf -e smtpd_sender_restrictions=reject") for c in cmds)
    assert "check_client_access cidr:$f" in X.SCRIPT_RELAIS and "postconf -h mynetworks" in X.SCRIPT_RELAIS
    assert ("mail", ("postfix", "check"), None) in ex.appels


def test_envoi_desactive_aucune_carte(X):
    ajout(X, Exec(), envoi=False)
    assert X.generer_postfix(X.entrees())[X.PF_SASL] == "\n"


def test_retour_arriere_postfix_si_check_echoue(X):
    ex = Exec(echoue=lambda cmd: cmd == ("postfix", "check"))
    erreurs = ajout(X, ex) and X.appliquer_tout("mail", "roundcube", ex)
    assert any("check" in e for e in erreurs)
    assert any(c[:3] == ("sh", "-c", X.SCRIPT_RESTAURER) for _ct, c, _e in ex.appels)
    assert "mail_externe_postfix_retour" in (X._tmp / "audit.log").read_text()


def test_rien_pose_sans_boite_filtree(X):
    ex = Exec()
    assert X.appliquer_tout("mail", "roundcube", ex) == [] and not ex.appels


def test_migration_rapatriement_conserve_puis_conversion(X):
    d = X._tmp / "secrets"
    d.mkdir(mode=0o700)
    (d / "old@secubox.in.json").write_text(json.dumps({"local_user": "old@secubox.in", "host": "imap.gmail.com", "port": 993,
                                                       "user": "old@gmail.com", "password": SECRET, "ssl": "imaps"}))
    assert X.entrees()[0]["mode"] == "sync"
    p = X.convertir("old@secubox.in", "mail", "roundcube", Exec())
    assert p["mode"] == "filtre" and p["profil"] == "gmail" and p["adresse"] == "old@gmail.com" and p["envoi"] is False


def test_attente_apres_echecs_auth(X):
    import datetime as dt
    t = dt.datetime(2026, 12, 15, 10, 0, tzinfo=dt.timezone.utc)
    e = X.fusionner({}, {"ok": False, "auth_echec": True, "erreur": "authentification"}, t)
    assert e["echecs_auth"] == 1 and e["prochain_essai"] == "2026-12-15T10:15:00Z"
    e = X.fusionner(e, {"ok": False, "auth_echec": True}, t)
    assert e["prochain_essai"] == "2026-12-15T10:30:00Z"
    assert X.en_attente(e, t) and not X.en_attente(e, t + dt.timedelta(hours=1))
    assert X.attente_auth(20) == X.BACKOFF_MAX_S
    ok = X.fusionner(e, {"ok": True, "couleurs": {"rouge": 2}, "importes": 2}, t)
    assert ok["echecs_auth"] == 0 and ok["prochain_essai"] is None and ok["compteurs"]["20261215"] == {"rouge": 2}


def test_relever_saute_si_en_attente_et_ne_recopie_pas_stderr(X):
    ajout(X, Exec())
    (X._tmp / "etat").mkdir(exist_ok=True)
    (X._tmp / "etat" / "moi@secubox.in.json").write_text(json.dumps({"prochain_essai": "2999-01-01T00:00:00Z"}))
    ex = Exec()
    assert X.relever("mail", executer=ex)["moi@secubox.in"]["erreur"] == "attente_authentification"
    assert not any(c[:2] == ("python3", "-I") for _ct, c, _e in ex.appels)

    def ex2(ct, *cmd, entree=None, timeout=120):
        return subprocess.CompletedProcess(cmd, 0 if cmd[0] == "sh" else 1, "", "Traceback ... " + SECRET)
    r = X.relever("mail", executer=ex2, forcer=True)
    assert r["moi@secubox.in"]["erreur"] == "sortie_illisible"
    assert SECRET not in (X._tmp / "etat" / "moi@secubox.in.json").read_text()


def test_usurpation_miroir_et_lua(X):
    a = {"moi@perso.fr"}
    assert X.usurpation_externe(a, "Moi@Perso.fr", False, "fail", "pass", "allow")
    assert X.usurpation_externe(a, "moi@perso.fr", False, "na", "none", "none")
    assert not X.usurpation_externe(a, "moi@perso.fr", False, "allow", "pass", "allow")
    assert not X.usurpation_externe(a, "moi@perso.fr", True, "fail", "fail", "none")
    assert not X.usurpation_externe(a, "autre@perso.fr", False, "fail", "fail", "none")
    lua = (PKG / "templates" / "rspamd" / "sbx_externes.lua").read_text()
    assert "dmarc == 'fail' or (dkim ~= 'allow' and spf ~= 'pass')" in lua and "task:get_user()" in lua
    arc = (PKG / "templates" / "rspamd" / "sbx_arc_en_ciel.lua").read_text()
    assert "sbx_externe_usurpation(task, dmarc, spf, dkim)" in arc


def test_identites_roundcube(X):
    ajout(X, Exec())
    sql, voulues = X.sql_identites(X.entrees(), {("moi@secubox.in", "vieux@perso.fr")})
    assert "INSERT INTO identities" in sql and "'moi@perso.fr'" in sql and "username = 'moi@secubox.in'" in sql
    assert "UPDATE identities SET del = 1" in sql and "'vieux@perso.fr'" in sql and "standard = 0" in sql
    assert voulues == {("moi@secubox.in", "moi@perso.fr")}


def test_validation_refuse(X):
    for k in ({"profil": "x"}, {"local_user": "a'b@x.fr"}, {"password": "a\nb"}, {"host": "-x"}, {"adresse": "moi@secubox.in"}):
        with pytest.raises(ValueError):
            X.valider_ajout({"local_user": "moi@secubox.in", "profil": "imap", "user": "u@x.fr", "password": "p",
                             "host": "imap.x.fr", "smtp_host": "smtp.x.fr"} | k)


def test_minuterie_selon_boites(X):
    appels = []
    assert X.minuterie([], lambda *c: appels.append(c)) == "inactive" and appels[-1][1] == "disable"
    assert X.minuterie([{"local_user": "a@b.fr"}], lambda *c: appels.append(c)) == "active" and appels[-1][1] == "enable"


def test_api_et_panneau():
    api = (PKG / "api" / "routers" / "externes.py").read_text()
    assert '@router.get("/externes/profils", dependencies=[Depends(require_lecture)])' in api
    for route in ('@router.get("/externes"', '@router.post("/externes"', '@router.delete("/externes/{local_user}"',
                  '@router.post("/externes/{local_user}/convertir"', '@router.post("/externes/{local_user}/run"'):
        assert route + ", dependencies=[Depends(require_jwt)])" in api
    assert "input=json.dumps(entree)" in api and "MAILCTL_PASSWORD" not in api
    html = (PKG / "www" / "mail" / "index.html").read_text()
    assert 'id="pExt"' in html and 'src="externes.js"' in html and "Une copie reste chez le fournisseur" in html
    ctl = (PKG / "sbin" / "mailctl").read_text()
    assert "externes)    shift; cmd_externes" in ctl and '.get("mode","sync")=="sync"' in ctl
    assert "ExecStart=/usr/sbin/mailctl externes run" in (PKG / "debian" / "secubox-mail-imap-sync.service").read_text()


# ─── Revue de sécurité (#4729) ───────────────────────────────────────────────
class ServeurMenteur(FauxImap):
    """Annonce une petite taille, renvoie plus ; ou n'annonce aucune taille."""

    def __init__(self, dossiers, sans_taille=()):
        super().__init__(dossiers)
        self.sans_taille, self.demandes = set(sans_taille), []

    def uid(self, cmd, *a):
        if cmd == "FETCH":
            self.demandes.append(a[1])
            uid = int(a[0])
            if a[1] == "(RFC822.SIZE)":
                return ("OK", [b"1 (UID %d)" % uid]) if uid in self.sans_taille else ("OK", [b"1 (UID %d RFC822.SIZE 10)" % uid])
        return super().uid(cmd, *a)


def test_lecture_bornee_et_taille_inconnue_refusee():
    gros = msg(1, corps="x" * 5000)
    s = ServeurMenteur({"INBOX": (1, {1: gros, 2: msg(2)})}, sans_taille={2})
    r, livres, _ = releve(s, plafonds={"taille_max": 1000})
    o = r.executer()
    assert "(BODY.PEEK[]<0.1001>)" in s.demandes             # jamais plus que le plafond + 1
    assert o["ignores_taille"] == 1 and not livres
    assert o["echecs_message"] == 1 and o["etat"]["a_reprendre"]["INBOX"] == {"2": 1}


def test_echec_d_un_message_ne_bloque_pas_la_boite_et_reprise_bornee():
    s = FauxImap({"INBOX": (1, {1: msg(1), 2: msg(2), 3: msg(3)})})
    refus = {2}

    def livrer(b, bo, e, d):
        if b"<2@t>" in b and 2 in refus:
            raise R.ErreurReleve("livraison_refusee")
        livres.append(b)
    livres = []
    r, _, _ = releve(s, livrer=livrer)
    o = r.executer()
    assert o["importes"] == 2 and o["echecs_message"] == 1 and o["etat"]["dossiers"]["INBOX"]["dernier_uid"] == 3
    assert o["etat"]["a_reprendre"]["INBOX"] == {"2": 1}
    for _ in range(2):                                      # essais_max = 3 : abandonné au troisième échec
        o = releve(s, etat=o["etat"], livrer=livrer)[0].executer()
    assert o["abandonnes"] == 1 and "INBOX" not in o["etat"]["a_reprendre"]
    o = releve(s, etat={**o["etat"], "a_reprendre": {"INBOX": {"2": 1}}}, livrer=livrer)
    refus.clear()
    out = o[0].executer()
    assert out["importes"] == 1 and "INBOX" not in out["etat"]["a_reprendre"]


def test_panne_systeme_arrete_sans_avancer():
    s = FauxImap({"INBOX": (1, {1: msg(1)})})

    def analyser(b, bo, d):
        raise R.ErreurReleve("rspamd_indisponible")
    r, _, _ = releve(s, analyser=analyser)
    with pytest.raises(R.ErreurReleve):
        r.executer()
    assert r.etat["dossiers"]["INBOX"]["dernier_uid"] == 0


def test_expediteur_enveloppe_valide_sinon_nul():
    assert R.expediteur_enveloppe(b"Return-Path: <a b@x>\r\n\r\nc") == ""
    assert R.expediteur_enveloppe(b"Return-Path: <x\r\n RCPT TO:<y@z>>\r\n\r\nc") == ""
    assert R.expediteur_enveloppe(b"Return-Path: <ok@ext.test>\r\n\r\nc") == "ok@ext.test"


def test_empreinte_message_id_date_from_taille():
    a = msg(1)
    assert R.empreinte(a) == R.empreinte(a)
    assert R.empreinte(a) != R.empreinte(msg(1, corps="autre contenu, même Message-ID"))
    assert R.empreinte(a) != R.empreinte(msg(1, extra="Date: Mon, 14 Dec 2026 10:00:00 +0000\r\n"))


def test_erreur_imap_garde_le_progres(capsys, monkeypatch):
    class Coupe(FauxImap):
        def uid(self, cmd, *a):
            if cmd == "FETCH" and int(a[0]) == 2:
                raise R.imaplib.IMAP4.abort("coupé")
            return super().uid(cmd, *a)
    s = Coupe({"INBOX": (1, {1: msg(1), 2: msg(2)})})
    monkeypatch.setattr(R.sys, "stdin", __import__("io").StringIO(json.dumps({"boite": "moi@secubox.in", "imap": {}})))
    monkeypatch.setattr(R.Releve, "_imap", lambda self, *a: s)
    monkeypatch.setattr(R.Releve.__init__, "__defaults__", (None, lambda *a: {}, lambda *a: None, lambda *a: None, R.time.monotonic))
    R.main()
    d = json.loads(capsys.readouterr().out)
    assert d["ok"] is False and d["etat"]["dossiers"]["INBOX"]["dernier_uid"] == 1


def test_pas_de_transport_global_relais_ouvert_alias(X):
    """Un alias local@ -> dehors dont l'enveloppe porte l'adresse externe ne doit JAMAIS partir par le fournisseur :
    aucune carte de transport globale, le FILTER n'existe que sur submission/submissions, après le contrôle."""
    ajout(X, Exec())
    cmds = X.commandes_postconf()
    plats = [" ".join(c) for c in cmds]
    assert not any("sender_dependent_default_transport_maps=" in c for c in plats)
    assert not any(c.startswith("postconf -e") and "transport" in c for c in plats)
    assert ["sh", "-c", X.SCRIPT_SANS_GLOBAL, "sbx", X.PF_TRANSPORT] in cmds          # ancienne carte globale retirée
    sub = [c for c in plats if "submission" in c and "smtpd_sender_restrictions" in c]
    assert len(sub) == 2 and all(c.index("reject_known_sender_login_mismatch") < c.index("check_sender_access") for c in sub)
    for c in plats:                                         # port 25 (smtpd/inet) : jamais de FILTER
        assert "smtp/inet" not in c


def test_deploiement_defait_signale_et_code_3(X, capsys, monkeypatch):
    ex = Exec(echoue=lambda cmd: cmd == ("postfix", "check"))
    ajout(X, ex)
    dep = X.lister()["deploiement"]
    assert dep["ok"] is False and any("check" in e for e in dep["erreurs"])
    monkeypatch.setattr(X, "attach", ex)
    monkeypatch.setattr(X, "appliquer_tout", lambda ct, wc, executer=None: ["postfix : échec (check)"])
    assert X.main(["deploy"]) == 3
    monkeypatch.setattr(X.sys, "stdin", __import__("io").StringIO(json.dumps(
        {"local_user": "moi@secubox.in", "profil": "ovh", "user": "moi@perso.fr", "password": SECRET, "remplacer": True})))
    assert X.main(["add"]) == 3
    assert SECRET not in capsys.readouterr().out


def test_ajout_sans_ecrasement_silencieux(X, capsys, monkeypatch):
    ajout(X, Exec())
    with pytest.raises(X.Conflit):
        ajout(X, Exec(), password="autre")
    assert json.loads((X._tmp / "secrets" / "moi@secubox.in.json").read_text())["password"] == SECRET
    ajout(X, Exec(), password="autre", remplacer=True)
    assert json.loads((X._tmp / "secrets" / "moi@secubox.in.json").read_text())["password"] == "autre"
    monkeypatch.setattr(X.sys, "stdin", __import__("io").StringIO(json.dumps(
        {"local_user": "moi@secubox.in", "profil": "ovh", "user": "moi@perso.fr", "password": "x"})))
    assert X.main(["add"]) == 4


def test_identifiant_sasl_sans_deux_points(X):
    with pytest.raises(ValueError):
        X.valider_ajout({"local_user": "moi@secubox.in", "profil": "ovh", "user": "moi:x@perso.fr", "password": "p"})


def test_identites_marquees_seules_retirees(X):
    ajout(X, Exec())
    sql, _ = X.sql_identites(X.entrees(), {("moi@secubox.in", "vieux@perso.fr")})
    assert f"'{X.MARQUE_RC}'" in sql.split("INSERT", 1)[1].split(";", 1)[0]
    assert f"organization = '{X.MARQUE_RC}'" in sql.split("UPDATE", 1)[1]


def test_script_relais_cidr_valides_seulement(tmp_path):
    import shutil
    X_ = charger("externes_r", PKG / "lib" / "mail" / "externes.py")
    if not shutil.which("awk"):
        pytest.skip("awk absent")
    b = tmp_path / "bin"
    b.mkdir()
    (b / "postconf").write_text("#!/bin/sh\n"
        'case "$1 $2" in "-h mynetworks") echo "127.0.0.0/8, [::ffff:127.0.0.0]/104 [::1]/128 10.100.0.1 hash:/etc/x mx.ex.fr 1.2.3.4/99 $(id)";;\n'
        '"-h smtpd_sender_restrictions") cat "$(dirname "$0")/cur" 2>/dev/null || echo "permit_sasl_authenticated, permit_mynetworks";;\n'
        '"-e "*) printf "%s" "$2" | sed "s/^smtpd_sender_restrictions=//" > "$(dirname "$0")/cur";; esac\n')
    (b / "postmap").write_text("#!/bin/sh\nexit 1\n")
    for f in b.iterdir():
        f.chmod(0o755)
    env = {"PATH": f"{b}:/usr/bin:/bin"}
    cidr = tmp_path / "relais.cidr"
    for _ in range(2):
        subprocess.run(["sh", "-c", X_.SCRIPT_RELAIS, "sbx", str(cidr), "sbx_externe_proprio"], env=env, check=True, timeout=20)
    lignes = cidr.read_text().splitlines()
    assert lignes == ["127.0.0.0/8\tsbx_externe_proprio", "::ffff:127.0.0.0/104\tsbx_externe_proprio",
                      "::1/128\tsbx_externe_proprio", "10.100.0.1/32\tsbx_externe_proprio"]
    cur = (b / "cur").read_text()
    assert cur.count("check_client_access") == 1 and cur.endswith("permit_sasl_authenticated permit_mynetworks")
    assert subprocess.run(["sh", "-c", X_.SCRIPT_RELAIS, "sbx", str(cidr), "x;rm"], env=env, timeout=20).returncode != 0


def test_api_acteur_et_conflit():
    api = (PKG / "api" / "routers" / "externes.py").read_text()
    assert '"SBX_ACTEUR": acteur' in api and "{2: 400, 4: 409}" in api and "remplacer: bool = False" in api
    for fn in ("externes_ajout", "externes_retrait", "externes_convertir", "externes_lancer"):
        assert "qui: dict = Depends(require_jwt)" in api.split("def " + fn, 1)[1].split(")", 1)[0] + ")" or \
            "qui: dict = Depends(require_jwt)" in api.split("def " + fn, 1)[1].split(":\n", 1)[0]
    unite = (PKG / "debian" / "secubox-mail-imap-sync.service").read_text()
    assert "ExecStart=-/usr/sbin/mailctl imap-sync run" in unite
    assert 'id="mExtDep"' in (PKG / "www" / "mail" / "index.html").read_text()
