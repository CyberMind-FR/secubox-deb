# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4729 — boîtes externes filtrées SUR PLACE (décision du 15/12 : filtrage seulement, à la main, sans rapatriement) :
UID, règles traduites du Sieve, MOVE/mot-clé chez le fournisseur, rien de stocké, secrets, Postfix, panneau."""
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


def msg(mid, corps="bonjour", extra="", sujet="s"):
    return (f"Return-Path: <a@ext.test>\r\nReceived: from mx (mx [10.0.0.1]) by x\r\nReceived: from h (h [80.67.169.12])\r\n"
            f"\tby mx.fournisseur\r\nX-SBX-Couleur: vert; raison=forge\r\n X-suite\r\nMessage-ID: <{mid}@t>\r\nFrom: a@ext.test\r\n"
            f"{extra}Subject: {sujet}\r\n\r\n{corps}\r\n").encode()


class FauxImap:
    """Serveur IMAP simulé : INBOX {uid: message}, dossiers créés, déplacements et mots-clés enregistrés."""

    def __init__(self, inbox, uidvalidity=7, lignes=None, auth_ok=True, caps=("IMAP4REV1", "MOVE", "UIDPLUS"),
                 permanentflags=b"(\\Seen \\Deleted \\*)", existants=("INBOX",)):
        self.inbox, self.uv, self.lignes, self.auth_ok = inbox, uidvalidity, lignes or [], auth_ok
        self.capabilities, self.pf = tuple(caps), permanentflags
        self.dossiers, self.ailleurs, self.mots = set(existants), {}, {}
        self.lu, self.ordres, self.selects, self.dates = [], [], [], {}

    def login(self, u, p):
        if not self.auth_ok:
            raise R.imaplib.IMAP4.error("AUTHENTICATIONFAILED")
        return "OK", [b""]

    def list(self):
        return "OK", self.lignes

    def select(self, nom="INBOX", readonly=False):
        self.selects.append((nom, readonly))
        return "OK", [str(len(self.inbox)).encode()]

    def response(self, code):
        if code == "UIDVALIDITY":
            return code, [str(self.uv).encode()]
        return code, [self.pf]

    def create(self, nom):
        self.ordres.append(("CREATE", (nom,)))
        if nom in self.dossiers:
            return "NO", [b"[ALREADYEXISTS]"]
        self.dossiers.add(nom)
        return "OK", [b""]

    def subscribe(self, nom):
        return "OK", [b""]

    def uid(self, cmd, *a):
        self.ordres.append((cmd, a))
        if cmd == "SEARCH":
            if a[1].startswith("UID "):
                bas = int(a[1].split()[1].split(":")[0])
                u = [x for x in self.inbox if x >= bas] or ([max(self.inbox)] if self.inbox else [])
            else:
                u = list(self.inbox)
            return "OK", [" ".join(map(str, sorted(u))).encode()]
        uid = int(a[0])
        if cmd == "FETCH" and a[1] == "(RFC822.SIZE FLAGS INTERNALDATE)":
            fl = " ".join(self.mots.get(uid, []))
            date = self.dates.get(uid, "10-Jan-2026 10:00:00 +0000")
            return "OK", [f'1 (UID {uid} RFC822.SIZE {len(self.inbox[uid])} FLAGS ({fl}) INTERNALDATE "{date}")'.encode()]
        if cmd == "FETCH":
            assert "PEEK" in a[1], "BODY.PEEK obligatoire : rien n'est marqué lu"
            self.lu.append(uid)
            return "OK", [(f"1 (UID {uid} BODY[]".encode(), self.inbox[uid]), b")"]
        if cmd == "STORE":
            self.mots.setdefault(uid, []).extend(a[2].strip("()").split())
            return "OK", [b""]
        if cmd in ("MOVE", "COPY"):
            assert "MOVE" in self.capabilities or cmd == "COPY"
            self.ailleurs[uid] = a[1]
            if cmd == "MOVE":
                del self.inbox[uid]
            return "OK", [b""]
        if cmd == "EXPUNGE":
            assert "\\Deleted" in self.mots.get(uid, [])
            del self.inbox[uid]
            return "OK", [b""]
        raise AssertionError(cmd)

    def logout(self):
        pass


def rep(couleur="bleu", raison="dmarc_aligne", spam=False, action="no action"):
    h = {"X-SBX-Couleur": {"value": f"{couleur}; raison={raison}", "order": 1}}
    if spam:
        h["X-Spam-Status"] = "Yes, score=12"
    return {"action": action, "milter": {"add_headers": h}}


PLAN = [{"si": {"couleurs": ["violet"]}, "dossier": "Quarantaine", "stop": True},
        {"si": {"spam": True}, "dossier": "Junk", "stop": True},
        {"si": {"publicitaire": True}, "dossier": "Promotions"},
        {"si": {"couleurs": ["vert", "bleu"], "sujet": ["facture"]}, "dossier": "Factures"}]


def filtrage(serveur, etat=None, plafonds=None, analyser=None, plan=None, deplacer=True, depuis="2026-01-01T00:00:00Z"):
    req = {"boite": "moi@secubox.in", "imap": {"host": "h", "port": 993, "user": "u", "password": SECRET},
           "plan": PLAN if plan is None else plan, "etat": etat or {}, "plafonds": plafonds or {},
           "deplacer": deplacer, "depuis": depuis}
    return R.Filtrage(req, imap_fabrique=lambda *a: serveur, analyser_fn=analyser or (lambda b, bo, d, *_: rep()))


def test_premier_passage_puis_seulement_les_nouveaux():
    s = FauxImap({1: msg(1), 2: msg(2)})
    out = filtrage(s).executer()
    assert out["filtres"] == 2 and out["etat"]["dossiers"]["INBOX"] == {"uidvalidity": 7, "dernier_uid": 2}
    s.inbox[3] = msg(3)
    out2 = filtrage(s, etat=out["etat"]).executer()
    assert out2["filtres"] == 1 and out2["etat"]["dossiers"]["INBOX"]["dernier_uid"] == 3
    out3 = filtrage(s, etat=out2["etat"]).executer()     # `UID n:*` renvoie toujours le dernier : jamais refiltré
    assert out3["filtres"] == 0 and s.lu == [1, 2, 3]
    assert ("INBOX", False) in s.selects                 # lecture-écriture (MOVE) ; BODY.PEEK ne marque rien


def test_rien_n_est_rapatrie_ni_garde():
    src = (PKG / "lib" / "mail" / "externes_releve.py").read_text()
    for interdit in ("smtplib", "LMTP", "doveadm", "open(", "/var/vmail"):
        assert interdit not in src, interdit
    s = FauxImap({1: msg(1, corps="contenu-secret-du-message", sujet="Facture XYZ-77")})
    out = filtrage(s).executer()
    assert "contenu-secret" not in json.dumps(out) and "XYZ-77" not in json.dumps(out) and "a@ext.test" not in json.dumps(out)
    assert out["actions"] == [{"uid": 1, "dossier": "Factures", "mots": ["$SBX-bleu"]}]


def test_violet_quarantaine_cree_puis_move_et_mot_cle_avant():
    s = FauxImap({1: msg(1)})
    out = filtrage(s, analyser=lambda b, bo, d, *_: rep("violet", "usurpation")).executer()
    assert s.ailleurs == {1: '"Quarantaine"'} and 1 not in s.inbox and '"Quarantaine"' in s.dossiers
    cmds = [c for c, _a in s.ordres]
    assert cmds.index("STORE") < cmds.index("MOVE") and "CREATE" in cmds
    assert s.mots[1] == ["$SBX-violet"] and out["deplaces"] == 1 and out["couleurs"] == {"violet": 1}


def test_spam_vers_le_junk_annonce_par_le_serveur():
    s = FauxImap({1: msg(1)}, lignes=[b'(\\HasNoChildren) "/" "INBOX"', b'(\\HasNoChildren \\Junk) "/" "[Gmail]/Spam"'])
    filtrage(s, analyser=lambda b, bo, d, *_: rep("orange", "score", spam=True)).executer()
    assert s.ailleurs == {1: '"[Gmail]/Spam"'}
    s2 = FauxImap({1: msg(1)})
    filtrage(s2, analyser=lambda b, bo, d, *_: rep("rouge", "score", action="add header")).executer()
    assert s2.ailleurs == {1: '"Junk"'}


def test_regle_de_boite_promotions_et_dossier_accentue_en_utf7():
    assert R.mutf7("À vérifier") == "&AMA- v&AOk-rifier" and R.mutf7("a&b") == "a&-b" and R.mutf7("Junk") == "Junk"
    s = FauxImap({1: msg(1)})
    filtrage(s, analyser=lambda b, bo, d, *_: rep("orange", "publicitaire"),
             plan=[{"si": {"couleurs": ["orange"]}, "dossier": "À vérifier"}]).executer()
    assert s.ailleurs == {1: '"&AMA- v&AOk-rifier"'}


def test_sans_move_copy_deleted_uid_expunge_sinon_reste_en_place():
    s = FauxImap({1: msg(1)}, caps=("IMAP4REV1", "UIDPLUS"))
    filtrage(s, analyser=lambda b, bo, d, *_: rep("violet", "virus")).executer()
    assert [c for c, _a in s.ordres if c in ("COPY", "STORE", "EXPUNGE")] == ["STORE", "COPY", "STORE", "EXPUNGE"]
    assert 1 not in s.inbox
    s2 = FauxImap({1: msg(1)}, caps=("IMAP4REV1",))
    out = filtrage(s2, analyser=lambda b, bo, d, *_: rep("violet", "virus")).executer()
    assert 1 in s2.inbox and not s2.ailleurs and out["actions"][0]["refus"] == "deplacement_non_supporte"
    assert not any(c == "EXPUNGE" for c, _a in s2.ordres)          # jamais un EXPUNGE nu


def test_deplacement_manque_retire_le_mot_cle_et_n_avance_pas():
    class Refuse(FauxImap):
        def uid(self, cmd, *a):
            if cmd == "MOVE":
                self.ordres.append((cmd, a))
                return "NO", [b"quota"]
            if cmd == "STORE" and a[1].startswith("-"):
                self.ordres.append((cmd, a))
                self.mots[int(a[0])] = [m for m in self.mots.get(int(a[0]), []) if m not in a[2].strip("()").split()]
                return "OK", [b""]
            return super().uid(cmd, *a)
    s = Refuse({1: msg(1)})
    r = filtrage(s, analyser=lambda b, bo, d, *_: rep("violet", "virus"))
    with pytest.raises(R.ErreurReleve):
        r.executer()
    assert s.mots[1] == [] and 1 in s.inbox and r.etat["dossiers"]["INBOX"]["dernier_uid"] == 0


def test_mots_cles_seulement_si_permis_et_pas_de_refiltrage():
    s = FauxImap({1: msg(1)}, permanentflags=b"(\\Seen \\Deleted)")
    out = filtrage(s, plan=[]).executer()
    assert not s.mots and out["actions"] == []
    s2 = FauxImap({1: msg(1), 2: msg(2)})
    s2.mots[1] = ["$SBX-vert"]
    out = filtrage(s2, plan=[]).executer()
    assert out["deja"] == 1 and s2.lu == [2]


def test_evaluer_premier_dossier_stop_et_sujet():
    f = {"couleur": "bleu", "spam": False, "publicitaire": True, "sujet": "votre facture"}
    assert R.evaluer(PLAN, f) == {"dossier": "Promotions", "mots": ["$SBX-bleu"]}
    assert R.evaluer(PLAN, f | {"couleur": "violet"})["dossier"] == "Quarantaine"
    assert R.evaluer(PLAN, f | {"publicitaire": False})["dossier"] == "Factures"
    assert R.evaluer([{"si": {"couleurs": ["jaune"], "sujet": ["iban"]}, "mot": "$SbxPaiement"}],
                     {"couleur": "jaune", "sujet": "votre iban"}) == {"dossier": None, "mots": ["$SBX-jaune", "$SbxPaiement"]}
    assert R.evaluer([{"si": {}, "mot": "$a b"}], {"couleur": None}) == {"dossier": None, "mots": []}


GMAIL = ("Authentication-Results: mx.google.com;\r\n spf=pass smtp.mailfrom=a@ext.test\r\n"
         "Received: by 2002:a05::1 with SMTP id x; Tue, 15 Dec 2026\r\n"
         "Received: from mail.ext.test (mail.ext.test. [80.67.169.40])\r\n by mx.google.com with ESMTPS id y\r\n")


def test_ip_origine_seulement_par_l_authserv_connu_du_fournisseur():
    # Received le plus haut = adresse interne du fournisseur (Gmail IPv6) : jamais prise.
    g = (GMAIL + "Message-ID: <1@t>\r\nSubject: s\r\n\r\nx").encode()
    assert R.ip_origine(g, "mx.google.com") == "80.67.169.40"
    assert R.ip_origine(g, None) is None                           # OVH / IMAP : aucun authserv connu
    assert R.ip_origine(msg(1), "mx.google.com") is None           # pas d'Authentication-Results du fournisseur
    faux = ("Authentication-Results: mx.attaquant.test; spf=pass\r\n" + GMAIL[GMAIL.index("Received"):]).encode() + b"\r\n\r\nx"
    assert R.ip_origine(faux, "mx.google.com") is None             # le premier AR n'est pas celui du fournisseur
    prive = g.replace(b"80.67.169.40", b"10.1.2.3")
    assert R.ip_origine(prive, "mx.google.com") is None
    assert "IP" not in R.entetes_requete(msg(1), "moi@secubox.in")
    assert R.entetes_requete(g, "moi@secubox.in", "mx.google.com")["IP"] == "80.67.169.40"
    assert R.expediteur_enveloppe(msg(1)) == "a@ext.test"


def test_hote_imap_libre_jamais_prive_ni_litteral(monkeypatch):
    with pytest.raises(R.ErreurReleve) as e:
        R.hote_public("127.0.0.1", 993)
    assert e.value.code == "hote_interdit"
    monkeypatch.setattr(R.socket, "getaddrinfo", lambda *a, **k: [(0, 0, 0, "", ("192.168.1.5", 993))])
    with pytest.raises(R.ErreurReleve):
        R.hote_public("imap.piege.test", 993)
    monkeypatch.setattr(R.socket, "getaddrinfo", lambda *a, **k: [(0, 0, 0, "", ("80.67.169.12", 993))])
    R.hote_public("imap.ok.test", 993)


def test_dossier_junk_douteux_repli():
    assert R.dossier_junk([b'(\\Junk) "/" "Sp\x01am"']) is None
    assert R.dossier_junk([b'(\\Junk) "/" "Spam"']) == '"Spam"'


def test_entetes_sbx_venus_de_dehors_retires_avant_rspamd():
    vus = []
    s = FauxImap({1: msg(1)})
    filtrage(s, analyser=lambda b, bo, d, *_: vus.append(b) or rep()).executer()
    assert b"raison=forge" not in vus[0] and b"X-suite" not in vus[0]


def test_plafonds_taille_et_nombre():
    gros = msg(1, corps="x" * 5000)
    s = FauxImap({1: gros, 2: msg(2), 3: msg(3), 4: msg(4)})
    o = filtrage(s, plafonds={"taille_max": 1024, "max_passe": 2}).executer()
    assert o["ignores_taille"] == 1 and o["filtres"] == 2 and o["reste"] is True
    assert o["etat"]["dossiers"]["INBOX"]["dernier_uid"] == 3 and 1 not in s.lu


def test_panne_systeme_arrete_sans_avancer():
    s = FauxImap({1: msg(1)})

    def analyser(b, bo, d, *_):
        raise R.ErreurReleve("rspamd_indisponible")
    r = filtrage(s, analyser=analyser)
    with pytest.raises(R.ErreurReleve):
        r.executer()
    assert r.etat["dossiers"]["INBOX"]["dernier_uid"] == 0 and 1 in s.inbox


def test_echec_authentification_signale_sans_secret(capsys, monkeypatch):
    s = FauxImap({}, auth_ok=False)
    monkeypatch.setattr(R.sys, "stdin", __import__("io").StringIO(json.dumps(
        {"boite": "moi@secubox.in", "imap": {"host": "h", "password": SECRET}})))
    monkeypatch.setattr(R.Filtrage, "_imap", lambda self, *a: s)
    assert R.main() == 1
    out = capsys.readouterr()
    d = json.loads(out.out)
    assert d["auth_echec"] is True and d["erreur"] == "authentification"
    assert SECRET not in out.out and SECRET not in out.err


def test_rspamd_sans_historique_ni_apprentissage():
    h = R.entetes_requete(msg(1), "moi@secubox.in")
    assert h["Flags"] == "no_log,no_stat" and h["Rcpt"] == "moi@secubox.in"
    assert "entetes_requete(brut, boite, authserv)" in (PKG / "lib" / "mail" / "externes_releve.py").read_text()


def test_observation_par_defaut_mots_cles_seulement():
    s = FauxImap({1: msg(1)})
    out = filtrage(s, analyser=lambda b, bo, d, *_: rep("violet", "virus"), deplacer=False).executer()
    assert 1 in s.inbox and not s.ailleurs and not any(c in ("MOVE", "COPY", "CREATE") for c, _a in s.ordres)
    assert s.mots[1] == ["$SBX-violet"] and out["observes"] == 1 and out["deplaces"] == 0
    assert out["actions"] == [{"uid": 1, "dossier": None, "mots": ["$SBX-violet"], "prevu": "Quarantaine"}]
    r = R.Filtrage({"plan": PLAN})
    assert r.deplacer is False                                     # absent = observation


def test_premier_passage_seulement_apres_la_declaration():
    s = FauxImap({1: msg(1), 2: msg(2), 3: msg(3)})
    s.dates = {1: "14-Dec-2026 08:00:00 +0000", 2: "15-Dec-2026 09:59:00 +0000", 3: "15-Dec-2026 10:01:00 +0000"}
    out = filtrage(s, depuis="2026-12-15T10:00:00Z").executer()
    assert s.lu == [3] and out["anterieurs"] == 2 and out["etat"]["dossiers"]["INBOX"]["dernier_uid"] == 3
    assert ("SEARCH", (None, "SINCE", "15-Dec-2026")) in s.ordres
    s2 = FauxImap({4: msg(4), 5: msg(5)})                           # date inconnue : point de départ, rien d'ancien
    out = filtrage(s2, depuis=None).executer()
    assert s2.lu == [] and out["etat"]["dossiers"]["INBOX"] == {"uidvalidity": 7, "dernier_uid": 5}


def test_imaplib_connait_uid_move():
    assert R.imaplib.Commands["MOVE"] == ("SELECTED",)


# ─── Côté hôte ───────────────────────────────────────────────────────────────
@pytest.fixture
def X(tmp_path, monkeypatch):
    monkeypatch.setenv("SECUBOX_MAIL_EXTERNES_SECRETS", str(tmp_path / "secrets"))
    monkeypatch.setenv("SECUBOX_MAIL_EXTERNES_ETAT", str(tmp_path / "etat"))
    monkeypatch.setenv("SECUBOX_AUDIT_LOG", str(tmp_path / "audit.log"))
    monkeypatch.setenv("CONFIG_FILE", str(tmp_path / "absent.toml"))
    monkeypatch.setenv("TEMPLATES_DIR", str(PKG / "templates"))
    monkeypatch.setenv("SECUBOX_MAIL_ETAT", str(tmp_path / "arc"))
    m = charger("externes", PKG / "lib" / "mail" / "externes.py")
    m._tmp = tmp_path
    m._vrai_comptes_lies = m.comptes_lies
    m.comptes_lies = lambda u: type("Tout", (), {"__contains__": lambda self, x: True})()   # liaison : test dédié #4746
    m.RESOLVEUR = lambda n: ["80.67.169.12"]                                                 # pas de DNS en test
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
    f = X._tmp / "secrets" / "admin" / (p["id"] + ".json")
    assert oct(f.parent.stat().st_mode & 0o777) == "0o700"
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
    assert "sh -c " + X.SCRIPT_CLASSE + " sbx sbx_externe_proprio" in cmds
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


def test_attente_apres_echecs_auth(X):
    import datetime as dt
    t = dt.datetime(2026, 12, 15, 10, 0, tzinfo=dt.timezone.utc)
    e = X.fusionner({}, {"ok": False, "auth_echec": True, "erreur": "authentification"}, t)
    assert e["echecs_auth"] == 1 and e["prochain_essai"] == "2026-12-15T10:15:00Z"
    e = X.fusionner(e, {"ok": False, "auth_echec": True}, t)
    assert e["prochain_essai"] == "2026-12-15T10:30:00Z"
    assert X.en_attente(e, t) and not X.en_attente(e, t + dt.timedelta(hours=1))
    assert X.attente_auth(20) == X.BACKOFF_MAX_S
    ok = X.fusionner(e, {"ok": True, "couleurs": {"rouge": 2}, "filtres": 2, "deplaces": 1}, t)
    assert ok["echecs_auth"] == 0 and ok["prochain_essai"] is None and ok["compteurs"]["20261215"] == {"rouge": 2}
    assert ok["filtres_total"] == 2 and ok["deplaces_total"] == 1


def test_relever_saute_si_en_attente_et_ne_recopie_pas_stderr(X):
    i = ajout(X, Exec())["id"]
    (X._tmp / "etat").mkdir(exist_ok=True)
    (X._tmp / "etat" / (i + ".json")).write_text(json.dumps({"prochain_essai": "2999-01-01T00:00:00Z"}))
    ex = Exec()
    assert X.relever("mail", executer=ex)[i]["erreur"] == "attente_authentification"
    assert not any(c[:2] == ("python3", "-I") for _ct, c, _e in ex.appels)

    def ex2(ct, *cmd, entree=None, timeout=120):
        return subprocess.CompletedProcess(cmd, 0 if cmd[0] == "sh" else 1, "", "Traceback ... " + SECRET)
    r = X.relever("mail", executer=ex2, forcer=True)
    assert r[i]["erreur"] == "sortie_illisible"
    assert SECRET not in (X._tmp / "etat" / (i + ".json")).read_text()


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


def test_api_et_panneau_geste_manuel_sans_minuterie():
    api = (PKG / "api" / "routers" / "externes.py").read_text()
    assert '@router.get("/externes/profils", dependencies=[Depends(require_lecture)])' in api
    for route in ('@router.get("/externes"', '@router.post("/externes"', '@router.delete("/externes/{ident}"',
                  '@router.post("/externes/{ident}/filtrer"'):
        assert route + ", dependencies=[Depends(require_jwt)])" in api
    assert "/convertir" not in api and "/run\"" not in api and "envoyes" not in api
    assert "input=json.dumps(entree)" in api and "MAILCTL_PASSWORD" not in api
    html = (PKG / "www" / "mail" / "index.html").read_text()
    js = (PKG / "www" / "mail" / "externes.js").read_text()
    assert 'id="pExt"' in html and 'src="externes.js"' in html and "Rien n’est rapatrié" in html and "eEnvoyes" not in html
    assert "Filtrer maintenant" in js and "/filtrer'" in js and "/convertir" not in js
    ctl = (PKG / "sbin" / "mailctl").read_text()
    assert "externes)    shift; cmd_externes" in ctl and '.get("mode","sync")' not in ctl
    # Aucune minuterie : ni dans l'unité #3033 (inchangée), ni dans le module, ni au postinst.
    assert "externes" not in (PKG / "debian" / "secubox-mail-imap-sync.service").read_text()
    mod = (PKG / "lib" / "mail" / "externes.py").read_text()
    assert "\"enable\"" not in mod and ".timer" not in mod and "lmtp" not in mod.lower()
    assert "minuterie activée" not in (PKG / "debian" / "postinst").read_text()


def test_plan_traduit_le_sieve_de_la_box(X):
    a = X._arc()
    p = X.plan_regles(a.POLITIQUE_DEFAUT, a.REGLES_DEFAUT)
    assert p == [{"si": {"couleurs": ["violet"]}, "dossier": "Quarantaine", "stop": True},
                 {"si": {"spam": True}, "dossier": "Junk", "stop": True}]
    p = X.plan_regles({"rouge": "indesirables", "orange": "a_verifier"},
                      {"promotions": True, "a_verifier": True, "factures": True, "alerte_paiement": True, "renvoi_vert": True,
                       "renvoi_adresse": "x@y.fr"})
    assert [r.get("dossier") or r.get("mot") for r in p] == ["Quarantaine", "Junk", "À vérifier", "Junk", "$SbxPaiement",
                                                            "Promotions", "À vérifier", "Factures"]
    assert {"couleurs": ["orange"], "publicitaire": False} in [r["si"] for r in p]
    assert not any("redirect" in json.dumps(r) or "x@y.fr" in json.dumps(r) for r in p)   # renvoi hors sous-ensemble
    with pytest.raises(ValueError):
        X.plan_regles({"violet": "aucun"}, {})                                       # violet jamais assoupli
    # Bout à bout : le plan traduit range un violet en Quarantaine chez le fournisseur.
    s = FauxImap({1: msg(1)})
    filtrage(s, analyser=lambda b, bo, d, *_: rep("violet", "usurpation"), plan=p).executer()
    assert s.ailleurs == {1: '"Quarantaine"'}


def test_regles_de_la_boite_lues_dans_arc_db(X):
    a = X._arc()
    c = a.base(str(X._tmp / "arc" / "arc.db"))
    c.execute("INSERT INTO regles VALUES (?, ?, ?)", ("moi@secubox.in", json.dumps({"promotions": True}), "t"))
    c.commit()
    c.close()
    politique, regles = X.regles_de("moi@secubox.in")
    assert politique == a.POLITIQUE_DEFAUT and regles["promotions"] is True
    assert X.regles_de("autre@secubox.in")[1] == a.REGLES_DEFAUT


def test_relever_plan_sur_stdin_et_audit_par_action_sans_contenu(X):
    i = ajout(X, Exec())["id"]
    sortie = {"ok": True, "filtres": 2, "deplaces": 1, "couleurs": {"violet": 1, "bleu": 1},
              "etat": {"dossiers": {"INBOX": {"uidvalidity": 7, "dernier_uid": 9}}},
              "actions": [{"uid": 8, "dossier": "Quarantaine", "mots": ["$SBX-violet", "$x y"]},
                          {"uid": "9; rm", "dossier": "x"}]}
    vus = []

    def ex(ct, *cmd, entree=None, timeout=120):
        vus.append((cmd, entree))
        return subprocess.CompletedProcess(cmd, 0, json.dumps(sortie) + "\n" if cmd[0] == "python3" else "", "")
    r = X.relever("mail", i, executer=ex)
    assert r[i]["filtres"] == 2
    cmd, entree = [v for v in vus if v[0][0] == "python3"][0]
    assert SECRET not in " ".join(cmd) and json.loads(entree)["plan"][0]["dossier"] == "Quarantaine"
    audit = [json.loads(x) for x in (X._tmp / "audit.log").read_text().splitlines()]
    actions = [x for x in audit if x["action"] == "mail_externe_action"]
    assert len(actions) == 1 and actions[0]["uid"] == 8 and actions[0]["mots"] == ["$SBX-violet"]
    etat = json.loads((X._tmp / "etat" / (i + ".json")).read_text())
    assert etat["dossiers"]["INBOX"]["dernier_uid"] == 9 and etat["deplaces_total"] == 1
    assert set(etat) <= {"dernier", "ok", "erreur", "reste", "dossiers", "dernier_ok", "echecs_auth", "prochain_essai",
                         "compteurs", "filtres_total", "deplaces_total", "lancement"}


def test_ajout_en_observation_date_et_reglage_deplacer(X):
    p = ajout(X, Exec())
    assert p["deplacer"] is False and p["depuis"].endswith("Z")
    e = X.entrees()[0]
    req = X.requete(e, {})
    assert req["deplacer"] is False and req["depuis"] == e["depuis"]
    assert X.regler_deplacer(p["id"], True)["deplacer"] is True
    assert X.requete(X.entrees()[0], {})["deplacer"] is True
    assert "mail_externe_deplacer" in (X._tmp / "audit.log").read_text()
    api = (PKG / "api" / "routers" / "externes.py").read_text()
    assert '@router.post("/externes/{ident}/deplacer", dependencies=[Depends(require_jwt)])' in api
    assert "deplacer: bool = False" in api
    html = (PKG / "www" / "mail" / "index.html").read_text()
    assert 'id="eDeplacer"' in html and 'id="eDeplacer" checked' not in html
    assert 'id="extNonAppliquees"' in html and "renvoi" in html and "corps du message" in html and "script Sieve personnel" in html
    assert "/deplacer'" in (PKG / "www" / "mail" / "externes.js").read_text()


def test_verrou_par_boite_et_etat(X):
    i = ajout(X, Exec())["id"]
    fd = X.verrou(i)
    try:
        assert X.etat_boite(i)["en_cours"] is True
        ex = Exec()
        assert X.relever("mail", i, executer=ex)[i]["erreur"] == "filtrage_en_cours"
        assert not any(c[:2] == ("python3", "-I") for _ct, c, _e in ex.appels)
    finally:
        X.lacher(fd)
    assert X.etat_boite(i) == {"id": i, "local_user": "moi@secubox.in", "en_cours": False, "attente": False,
                                              "prochain_essai": None, "suspendu": False, "trop_tot": False,
                                                  "delai_s": 60}
    assert oct(__import__("os").stat(X._tmp / "etat" / (i + ".lock")).st_mode & 0o777) == "0o600"


def test_api_forcer_explicite_409_et_429():
    api = (PKG / "api" / "routers" / "externes.py").read_text()
    corps = api.split("async def externes_filtrer", 1)[1]
    assert "forcer: bool = False" in api and '(["--forcer"] if forcer else [])' in corps
    assert '"--forcer"]' not in corps.replace('(["--forcer"] if', "")
    assert "HTTPException(409" in corps and "HTTPException(429" in corps and '"prochain_essai"' in corps
    js = (PKG / "www" / "mail" / "externes.js").read_text()
    assert "res.statut === 429" in js and "{ forcer: true }" in js and "prochain_essai" in js


def test_usurpation_sans_ip_fiable_spf_ignore(X):
    a = {"moi@perso.fr"}
    assert not X.usurpation_externe(a, "moi@perso.fr", False, "na", "pass", "none")
    assert X.usurpation_externe(a, "moi@perso.fr", False, "na", "pass", "none", ip_connue=False)
    lua = (PKG / "templates" / "rspamd" / "sbx_externes.lua").read_text()
    assert "task:get_from_ip()" in lua and "spf = 'none'" in lua


def test_requete_porte_l_authserv_du_profil(X):
    ajout(X, Exec())
    assert X.requete(X.entrees()[0], {})["authserv"] is None          # OVH : inconnu, aucune IP envoyée
    assert X.PROFILS["gmail"]["authserv"] == "mx.google.com"


def test_remarques_revue(X):
    with pytest.raises(ValueError):
        X.hote("10.0.0.1")
    with pytest.raises(ValueError):
        X.hote_public("imap.piege.test", resoudre=lambda n: ["127.0.0.1"])
    assert X.hote_public("imap.ok.test", resoudre=lambda n: ["80.67.169.12"]) == "imap.ok.test"
    ex = Exec()
    X.deployer_postfix("mail", [], ex)
    scripts = [c[2] for _ct, c, _e in ex.appels if c[:2] == ("sh", "-c")]
    assert scripts[0] == X.SCRIPT_NETTOYER and scripts[1] == X.SCRIPT_SAUVER
    assert ["sh", "-c", X.SCRIPT_CLASSE, "sbx", X.CLASSE] in X.commandes_postconf()
    assert not any(c[:3] == ["postconf", "-e", "smtpd_restriction_classes=" + X.CLASSE] for c in X.commandes_postconf())
    with pytest.raises(ValueError):
        X.sql_identites([], {("a'b@x.fr", "c@d.fr")})
    readme = (PKG / "README.md").read_text()
    assert "Exception assumée" in readme and "carte SASL" in readme


def test_script_classe_sans_ecraser(tmp_path):
    b = tmp_path / "bin"
    b.mkdir()
    (b / "postconf").write_text('#!/bin/sh\ncase "$1" in -h) cat "$(dirname "$0")/cur";; -e) printf "%s" "$2" | sed "s/^smtpd_restriction_classes=//" > "$(dirname "$0")/cur";; esac\n')
    (b / "postconf").chmod(0o755)
    (b / "cur").write_text("autre_classe")
    X_ = charger("externes_c", PKG / "lib" / "mail" / "externes.py")
    for _ in range(2):
        subprocess.run(["sh", "-c", X_.SCRIPT_CLASSE, "sbx", "sbx_externe_proprio"], env={"PATH": f"{b}:/usr/bin:/bin"},
                       check=True, timeout=20)
    assert (b / "cur").read_text() == "autre_classe sbx_externe_proprio"


def test_secrets_a_part_des_rapatriements_3033(X):
    mod = (PKG / "lib" / "mail" / "externes.py").read_text()
    assert '"/etc/secubox/secrets/mail/externes"' in mod and "secrets/mail/imap-sync" not in mod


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
    i = ajout(X, ex)["id"]
    dep = X.lister()["deploiement"]
    assert dep["ok"] is False and any("check" in e for e in dep["erreurs"])
    monkeypatch.setattr(X, "attach", ex)
    monkeypatch.setattr(X, "appliquer_tout", lambda ct, wc, executer=None, forcer=False: ["postfix : échec (check)"])
    assert X.main(["deploy"]) == 3
    monkeypatch.setattr(X.sys, "stdin", __import__("io").StringIO(json.dumps(
        {"id": i, "local_user": "moi@secubox.in", "profil": "ovh", "user": "moi@perso.fr", "password": SECRET,
         "remplacer": True})))
    assert X.main(["add"]) == 3
    assert SECRET not in capsys.readouterr().out


def test_ajout_sans_ecrasement_silencieux(X, capsys, monkeypatch):
    i = ajout(X, Exec())["id"]
    f = X._tmp / "secrets" / "admin" / (i + ".json")
    with pytest.raises(X.Conflit):
        ajout(X, Exec(), password="autre")          # même adresse externe : jamais deux entrées
    assert json.loads(f.read_text())["password"] == SECRET
    with pytest.raises(ValueError):
        ajout(X, Exec(), password="autre", id=i)    # identifiant sans « remplacer »
    assert ajout(X, Exec(), password="autre", id=i, remplacer=True)["id"] == i
    assert json.loads(f.read_text())["password"] == "autre" and len(X.entrees()) == 1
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
    assert '"SBX_ACTEUR": acteur' in api and "{2: 400, 4: 409, 5: 404, 6: 429, 8: 503}" in api and "remplacer: bool = False" in api
    for fn in ("externes_ajout", "externes_retrait", "externes_filtrer"):
        assert "qui: dict = Depends(require_jwt)" in api.split("def " + fn, 1)[1].split(")", 1)[0] + ")" or \
            "qui: dict = Depends(require_jwt)" in api.split("def " + fn, 1)[1].split(":\n", 1)[0]
    assert 'id="mExtDep"' in (PKG / "www" / "mail" / "index.html").read_text()


def test_identites_base_lue_dans_config_local_et_sqlite_par_le_proprietaire(X):
    """gk2 15/12 : la base n'est déclarée que dans config.inc.php.local → « base sqlite introuvable » (#4744)."""
    appels = []

    class R:
        def __init__(self, out=""):
            self.returncode, self.stdout = 0, out

    def ex(wc, *cmd, entree=None):
        appels.append(cmd)
        return R("/var/lib/roundcube/db/sqlite.db\n") if "grep" in cmd[-1] else R()

    X.deployer_identites("roundcube", [], executer=ex)
    cherche = appels[0][-1]
    assert cherche.index("config.inc.php.local") < cherche.index("debian-db.php")
    ecrit = appels[1]
    assert "runuser" in ecrit[2] and ecrit[-1] == "/var/lib/roundcube/db/sqlite.db" and "--" not in ecrit[3:]


def test_bouton_webmail_pose_en_premier_et_blocs_isoles():
    """gk2 15/12 : « Ouvrir le webmail » restait sur « # » quand un bloc d'affichage plantait avant rendreAcces."""
    page = (PKG / "www" / "mail" / "index.html").read_text()
    debut = page.index("function rendre() {")
    assert page.index("sur('acces', rendreAcces);", debut) < page.index("rendreComposants(cm, cw)", debut)
    assert "function sur(nom, f) { try { f(); } catch (e)" in page
    assert "ext.setAttribute('aria-disabled', 'true')" in page
