# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Boîtes externes filtrées (#4729) : relève d'UNE boîte distante, exécutée DANS le conteneur mail.

Lancé par `mailctl externes run` (lib/mail/externes.py) : `lxc-attach -n mail -- env HOME=/root python3 -I <ce fichier>`,
avec sur l'ENTRÉE STANDARD un JSON {boite, id, imap{host,port,user,password}, dossiers, gmail, etat, plafonds}. Le mot de
passe n'apparaît donc jamais dans un argument (visible par `ps` sur l'hôte) ni dans un journal ; il ne touche aucun disque.
Sortie : un JSON sur la sortie standard (état mis à jour, compteurs, code d'erreur sans détail sensible).

Pourquoi imaplib plutôt que `doveadm fetch`/`sync` en imapc : dsync écrit directement dans la boîte (ni rspamd, ni Sieve)
et imapc veut ses identifiants dans un fichier de configuration Dovecot. Ici chaque message nouveau suit le chemin d'un
courriel reçu : en-têtes X-SBX-* venus de dehors retirés -> rspamd (/checkv2, en-têtes du lot 1 appliqués : couleur,
score, X-Spam-*) -> X-SBX-Externe -> livraison LMTP (Sieve global, règles de la boîte, script personnel).

Copie gardée chez le fournisseur : la boîte distante est ouverte en EXAMINE (lecture seule) et lue en BODY.PEEK[] ;
rien n'est marqué lu, déplacé ni supprimé à distance. Seuls INBOX et (option) le dossier \\Sent sont lus ; chez Gmail
jamais « Tous les messages » (\\All) ni les libellés (doublons). Envoyés : déposés tels quels dans Sent (doveadm save),
sans filtrage — ce sont les messages de la personne.

Bibliothèque standard seulement (python3 -I dans un conteneur bookworm).
"""
from __future__ import annotations

import datetime as dt
import hashlib
import http.client
import imaplib
import ipaddress
import json
import re
import smtplib
import socket
import ssl
import subprocess
import sys
import time

PLAFONDS_DEFAUT = {"taille_max": 25 * 1024 * 1024, "max_passe": 200, "delai_s": 60, "budget_s": 600,
                   "historique_jours": 7, "vus_max": 5000, "essais_max": 3}
RSPAMD = ("127.0.0.1", 11333)
LMTP = "/run/dovecot/lmtp"

DRAPEAUX_EXCLUS = {"\\all", "\\junk", "\\trash", "\\drafts", "\\flagged", "\\important", "\\noselect"}
RE_LIST = re.compile(rb'^\((?P<drapeaux>[^)]*)\) (?P<sep>"[^"]*"|NIL) (?P<nom>.+)$')
RE_UID = re.compile(rb"UID (\d+)")
RE_TAILLE = re.compile(rb"RFC822\.SIZE (\d+)")
RE_EXP = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9.-]{1,253}$")
# Pannes du chemin (pas du message) : on s'arrête sans avancer, le message sera repris tel quel au passage suivant.
CODES_SYSTEME = {"rspamd_indisponible", "livraison_lmtp", "connexion"}
RE_RECU_IP = re.compile(r"\[(?:IPv6:)?([0-9A-Fa-f:.]+)\]")


class ErreurReleve(Exception):
    """Erreur sans détail sensible : `code` seul remonte au panneau et à l'audit."""

    def __init__(self, code: str, auth: bool = False):
        super().__init__(code)
        self.code, self.auth = code, auth


# ─── Fonctions pures (testées) ───────────────────────────────────────────────
def _nom_imap(brut: bytes) -> str:
    n = brut.strip()
    if n.startswith(b'"') and n.endswith(b'"'):
        n = n[1:-1].replace(b'\\"', b'"').replace(b"\\\\", b"\\")
    return n.decode("utf-8", "replace")


def choisir_dossiers(lignes_list: list, envoyes: bool) -> list:
    """INBOX toujours ; le dossier \\Sent si demandé. Jamais \\All (Gmail « Tous les messages »), jamais un libellé."""
    choix = [("INBOX", "reception")]
    if not envoyes:
        return choix
    for ligne in lignes_list or []:
        if not isinstance(ligne, bytes):
            continue
        m = RE_LIST.match(ligne)
        if not m:
            continue
        drapeaux = {d.lower() for d in m.group("drapeaux").decode("ascii", "replace").split()}
        if "\\sent" in drapeaux and not (drapeaux & DRAPEAUX_EXCLUS):
            choix.append((_nom_imap(m.group("nom")), "envoyes"))
            break
    return choix


def uids_a_lire(etat_dossier: dict | None, uidvalidity: int, uids_serveur: list) -> tuple[list, bool]:
    """UID strictement au-delà du dernier lu, si UIDVALIDITY n'a pas bougé. Sinon (premier passage, boîte recréée) :
    (uids fournis par la recherche SINCE, True = rebase). `*` renvoie toujours le dernier UID : on filtre."""
    e = etat_dossier or {}
    if e.get("uidvalidity") == uidvalidity and isinstance(e.get("dernier_uid"), int):
        return sorted(u for u in set(uids_serveur) if u > e["dernier_uid"]), False
    return sorted(set(uids_serveur)), True


def critere_depuis(jours: int, maintenant: dt.datetime | None = None) -> str:
    m = maintenant or dt.datetime.now(dt.timezone.utc)
    return (m - dt.timedelta(days=max(0, int(jours)))).strftime("%d-%b-%Y")


def _decouper(brut: bytes) -> tuple[bytes, bytes, bytes]:
    for sep in (b"\r\n\r\n", b"\n\n"):
        i = brut.find(sep)
        if i >= 0:
            return brut[:i], sep, brut[i + len(sep):]
    return brut, b"", b""


def _champs(entete: bytes) -> list:
    """Champs d'en-tête, lignes de continuation comprises (repliement RFC 5322)."""
    champs: list = []
    for ligne in entete.splitlines(keepends=True):
        if ligne[:1] in (b" ", b"\t") and champs:
            champs[-1] += ligne
        else:
            champs.append(ligne)
    return champs


def retirer_entetes_sbx(brut: bytes) -> bytes:
    """Un X-SBX-* venu de dehors n'est jamais cru (même règle que sbx_header_checks côté Postfix)."""
    entete, sep, corps = _decouper(brut)
    garde = [c for c in _champs(entete) if not c.lower().startswith(b"x-sbx-")]
    return b"".join(garde).rstrip(b"\r\n") + sep + corps if sep else b"".join(garde)


def valeur_entete(brut: bytes, nom: str) -> str | None:
    cle = nom.lower().encode() + b":"
    for c in _champs(_decouper(brut)[0]):
        if c.lower().startswith(cle):
            return re.sub(r"\s+", " ", c[len(cle):].decode("utf-8", "replace")).strip()
    return None


def ip_origine(brut: bytes) -> str | None:
    """Adresse publique du client vue par le MX du fournisseur : premier Received (le plus haut) qui en porte une."""
    for c in _champs(_decouper(brut)[0]):
        if not c.lower().startswith(b"received:"):
            continue
        for cand in RE_RECU_IP.findall(c.decode("utf-8", "replace")):
            try:
                ip = ipaddress.ip_address(cand)
            except ValueError:
                continue
            if ip.is_global:
                return str(ip)
    return None


def expediteur_enveloppe(brut: bytes) -> str:
    rp = valeur_entete(brut, "Return-Path") or ""
    m = re.fullmatch(r"\s*<([^<>\s]*)>\s*", rp)
    a = (m.group(1) if m else rp.strip()) or ""
    return a if RE_EXP.match(a) else ""                  # forme douteuse : expéditeur nul <>


def appliquer_milter(brut: bytes, reponse: dict) -> bytes:
    """En-têtes ajoutés/retirés par rspamd (lua_mime.modify_headers, milter_headers) appliqués au message."""
    milter = (reponse or {}).get("milter") or {}
    entete, sep, corps = _decouper(brut)
    champs = _champs(entete)
    for nom, n in (milter.get("remove_headers") or {}).items():
        cle = nom.lower().encode() + b":"
        idx = [i for i, c in enumerate(champs) if c.lower().startswith(cle)]
        cibles = idx if not isinstance(n, int) or n == 0 else ([idx[n - 1]] if 0 < n <= len(idx) else ([idx[n]] if -len(idx) <= n < 0 else []))
        for i in sorted(cibles, reverse=True):
            del champs[i]
    ajouts = []
    for nom, v in (milter.get("add_headers") or {}).items():
        valeurs = v if isinstance(v, list) else [v]
        for x in valeurs:
            val = x.get("value") if isinstance(x, dict) else x
            if val is None or not re.fullmatch(r"[A-Za-z0-9-]{1,76}", str(nom)):
                continue
            val = re.sub(r"[\r\n]+", " ", str(val))
            ajouts.append(f"{nom}: {val}\r\n".encode("utf-8"))
    return b"".join(ajouts) + b"".join(champs).rstrip(b"\r\n") + (sep or b"\r\n\r\n") + corps


def couleur(brut: bytes) -> str | None:
    v = valeur_entete(brut, "X-SBX-Couleur") or ""
    m = re.match(r"(vert|bleu|jaune|orange|rouge|violet)\b", v)
    return m.group(1) if m else None


def empreinte(brut: bytes) -> str:
    """Déduplication : Message-ID + Date + From + taille (un Message-ID seul se forge ou se réutilise) ; sans
    Message-ID, le contenu. Empreinte seulement : jamais l'adresse en clair dans l'état."""
    mid = valeur_entete(brut, "Message-ID")
    if not mid:
        return hashlib.sha256(brut).hexdigest()[:24]
    cle = "\x00".join((mid, valeur_entete(brut, "Date") or "", valeur_entete(brut, "From") or "", str(len(brut))))
    return hashlib.sha256(cle.encode("utf-8", "replace")).hexdigest()[:24]


def plafonds(brut: dict | None) -> dict:
    p = dict(PLAFONDS_DEFAUT)
    for k, v in (brut or {}).items():
        if k in p and isinstance(v, int) and v > 0:
            p[k] = v
    p["max_passe"] = min(p["max_passe"], 2000)
    p["taille_max"] = min(p["taille_max"], 100 * 1024 * 1024)
    return p


# ─── Effets (rspamd, LMTP, doveadm, IMAP) ───────────────────────────────────
def analyser(brut: bytes, boite: str, delai: int) -> dict:
    entetes = {"Rcpt": boite, "Deliver-To": boite, "Hostname": "externe.secubox.invalid", "Pass": "all"}
    ip = ip_origine(brut)
    if ip:
        entetes["IP"] = ip
    exp = expediteur_enveloppe(brut)
    if exp:
        entetes["From"] = exp
    c = http.client.HTTPConnection(*RSPAMD, timeout=delai)
    try:
        c.request("POST", "/checkv2", body=brut, headers=entetes)
        r = c.getresponse()
        corps = r.read()
        if r.status != 200:
            raise ErreurReleve("rspamd_http_%d" % r.status)
        return json.loads(corps)
    except (OSError, ValueError, http.client.HTTPException) as exc:
        raise ErreurReleve("rspamd_indisponible") from exc
    finally:
        c.close()


def livrer(brut: bytes, boite: str, exp: str, delai: int) -> None:
    try:
        with smtplib.LMTP(LMTP, timeout=delai) as s:
            refus = s.sendmail(exp or "<>", [boite], brut)
    except (smtplib.SMTPRecipientsRefused, smtplib.SMTPDataError) as exc:
        raise ErreurReleve("livraison_refusee") from exc          # refus du MESSAGE : mis de côté, la boîte continue
    except (OSError, smtplib.SMTPException) as exc:
        raise ErreurReleve("livraison_lmtp") from exc
    if refus:
        raise ErreurReleve("livraison_refusee")


def deposer_envoye(brut: bytes, boite: str, delai: int) -> None:
    try:
        subprocess.run(["doveadm", "save", "-u", boite, "-m", "Sent"], input=brut, capture_output=True,
                       timeout=delai, check=True)
    except (OSError, subprocess.SubprocessError) as exc:
        raise ErreurReleve("depot_envoyes") from exc


def _ok(typ, code: str):
    if typ != "OK":
        raise ErreurReleve(code)


class Releve:
    def __init__(self, req: dict, imap_fabrique=None, analyser_fn=analyser, livrer_fn=livrer, deposer_fn=deposer_envoye,
                 horloge=time.monotonic):
        self.req, self.p = req, plafonds(req.get("plafonds"))
        self.imap_fabrique = imap_fabrique or self._imap
        self.analyser, self.livrer, self.deposer, self.horloge = analyser_fn, livrer_fn, deposer_fn, horloge
        etat = req.get("etat") or {}
        self.etat = {"dossiers": dict(etat.get("dossiers") or {}), "vus": list(etat.get("vus") or [])[-self.p["vus_max"]:],
                     "a_reprendre": {k: dict(v) for k, v in (etat.get("a_reprendre") or {}).items() if isinstance(v, dict)}}
        self.vus = set(self.etat["vus"])
        self.res = {"importes": 0, "envoyes": 0, "ignores_taille": 0, "doublons": 0, "echecs_message": 0, "abandonnes": 0, "couleurs": {}, "reste": False}

    def _imap(self, host: str, port: int, delai: int):
        ctx = ssl.create_default_context()          # vérification du certificat et du nom : jamais désactivée
        return imaplib.IMAP4_SSL(host, port, ssl_context=ctx, timeout=delai)

    def _vu(self, h: str) -> None:
        self.vus.add(h)
        self.etat["vus"].append(h)
        if len(self.etat["vus"]) > self.p["vus_max"]:
            self.vus.discard(self.etat["vus"].pop(0))

    def executer(self) -> dict:
        imap = self.req.get("imap") or {}
        debut = self.horloge()
        try:
            m = self.imap_fabrique(imap.get("host", ""), int(imap.get("port", 993)), self.p["delai_s"])
        except (OSError, imaplib.IMAP4.error, ssl.SSLError) as exc:
            raise ErreurReleve("connexion") from exc
        try:
            try:
                m.login(imap.get("user", ""), imap.get("password", ""))
            except imaplib.IMAP4.error as exc:
                raise ErreurReleve("authentification", auth=True) from exc
            lignes = []
            if self.req.get("dossiers", {}).get("envoyes"):
                typ, lignes = m.list()
                lignes = lignes if typ == "OK" else []
            reste = self.p["max_passe"]
            for nom, role in choisir_dossiers(lignes, bool(self.req.get("dossiers", {}).get("envoyes"))):
                reste = self._dossier(m, nom, role, reste, debut)
                if reste <= 0 or self.horloge() - debut > self.p["budget_s"]:
                    self.res["reste"] = True
                    break
        finally:
            try:
                m.logout()
            except (OSError, imaplib.IMAP4.error):
                pass
        return {"ok": True, "etat": self.etat, **self.res}

    def _dossier(self, m, nom: str, role: str, reste: int, debut: float) -> int:
        quote = '"' + nom.replace("\\", "\\\\").replace('"', '\\"') + '"'
        typ, _ = m.select(quote, readonly=True)                     # EXAMINE : rien ne change chez le fournisseur
        _ok(typ, "dossier_" + role)
        typ, v = m.response("UIDVALIDITY")
        try:
            uidvalidity = int(v[0])
        except (TypeError, ValueError, IndexError):
            raise ErreurReleve("uidvalidity") from None
        e = self.etat["dossiers"].get(nom)
        if e and e.get("uidvalidity") == uidvalidity:
            typ, d = m.uid("SEARCH", None, "UID %d:*" % (int(e.get("dernier_uid", 0)) + 1))
        else:
            typ, d = m.uid("SEARCH", None, "SINCE", critere_depuis(self.p["historique_jours"]))
        _ok(typ, "recherche")
        uids = [int(x) for x in (d[0] or b"").split() if x.isdigit()] if d else []
        a_lire, rebase = uids_a_lire(e, uidvalidity, uids)
        if rebase:
            self.etat["dossiers"][nom] = e = {"uidvalidity": uidvalidity, "dernier_uid": 0}
            self.etat["a_reprendre"].pop(nom, None)
        reprise = self.etat["a_reprendre"].setdefault(nom, {})
        # Messages mis de côté d'abord (essais comptés), puis les nouveaux.
        for uid in sorted(int(u) for u in reprise) + a_lire:
            if reste <= 0 or self.horloge() - debut > self.p["budget_s"]:
                self.res["reste"] = True
                break
            try:
                reste -= self._message(m, uid, role)
                reprise.pop(str(uid), None)
            except ErreurReleve as exc:
                if exc.code in CODES_SYSTEME or exc.auth:
                    raise
                self.res["echecs_message"] += 1
                n = int(reprise.get(str(uid), 0)) + 1
                if n >= self.p["essais_max"]:
                    reprise.pop(str(uid), None)
                    self.res["abandonnes"] += 1
                else:
                    reprise[str(uid)] = n
            if uid in a_lire:
                e["dernier_uid"] = max(int(e.get("dernier_uid", 0)), uid)   # avancé après livraison ou mise de côté
        if not reprise:
            self.etat["a_reprendre"].pop(nom, None)
        return reste

    def _message(self, m, uid: int, role: str) -> int:
        """1 si le message a compté dans le plafond (lu), 0 s'il a été écarté pour sa taille."""
        typ, d = m.uid("FETCH", str(uid), "(RFC822.SIZE)")
        _ok(typ, "taille")
        t = RE_TAILLE.search(b" ".join(x if isinstance(x, bytes) else (x[0] if isinstance(x, tuple) else b"") for x in (d or [])))
        if not t:
            raise ErreurReleve("taille_inconnue")                # le serveur ne dit pas la taille : refusé
        if int(t.group(1)) > self.p["taille_max"]:
            self.res["ignores_taille"] += 1
            return 0
        # Lecture BORNÉE : un serveur qui ment sur la taille ne fait pas lire plus que le plafond (+1 pour le voir).
        typ, d = m.uid("FETCH", str(uid), "(BODY.PEEK[]<0.%d>)" % (self.p["taille_max"] + 1))
        _ok(typ, "lecture")
        brut = next((x[1] for x in d or [] if isinstance(x, tuple) and len(x) > 1), None)
        if brut is None:
            raise ErreurReleve("lecture")
        if len(brut) > self.p["taille_max"]:
            self.res["ignores_taille"] += 1
            return 0
        self._traiter(brut, role)
        return 1

    def _traiter(self, brut: bytes, role: str) -> None:
        h = empreinte(brut)
        if h in self.vus:
            self.res["doublons"] += 1
            return
        boite, delai = self.req["boite"], self.p["delai_s"]
        if role == "envoyes":
            self.deposer(brut, boite, delai)
            self.res["envoyes"] += 1
        else:
            propre = retirer_entetes_sbx(brut)
            rep = self.analyser(propre, boite, delai)
            msg = appliquer_milter(propre, rep)
            msg = ("X-SBX-Externe: %s\r\n" % re.sub(r"[^0-9a-f]", "", str(self.req.get("id", "")))[:32]).encode() + msg
            self.livrer(msg, boite, expediteur_enveloppe(brut), delai)
            c = couleur(msg) or "inconnue"
            self.res["couleurs"][c] = self.res["couleurs"].get(c, 0) + 1
            self.res["importes"] += 1
        self._vu(h)


def main() -> int:
    try:
        req = json.load(sys.stdin)
    except ValueError:
        print(json.dumps({"ok": False, "erreur": "entree_illisible"}))
        return 2
    r = Releve(req)
    try:
        sortie = r.executer()
    except ErreurReleve as exc:
        sortie = {"ok": False, "erreur": exc.code, "auth_echec": exc.auth, "etat": r.etat, **r.res}
    except (OSError, socket.timeout, imaplib.IMAP4.error, KeyError, ValueError) as exc:   # progrès partiel gardé
        sortie = {"ok": False, "erreur": "reseau_" + type(exc).__name__, "etat": r.etat, **r.res}
    print(json.dumps(sortie))
    return 0 if sortie.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
