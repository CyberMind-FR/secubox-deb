# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Boîtes externes filtrées (#4729) : filtrage SUR PLACE d'une boîte distante, exécuté DANS le conteneur mail.

Décision du propriétaire (15/12) : « ne faire que le filtrage sieve et forcer manuellement plutôt que de dédoubler les
contenus en les rapatriant ». Rien n'est donc copié sur la box : le message est lu en mémoire, noté par rspamd, puis
les règles de la boîte sont appliquées CHEZ LE FOURNISSEUR par IMAP (MOVE vers un dossier, mot-clé $SBX-<couleur>).

Lancé par `mailctl externes run BOITE` (lib/mail/externes.py) : `lxc-attach -n mail -- env HOME=/root python3 -I
<ce fichier>`, avec sur l'ENTRÉE STANDARD un JSON {boite, imap{host,port,user,password|oauth}, plan, etat, plafonds}. Le mot
de passe n'apparaît jamais dans un argument ni dans un journal ; il ne touche aucun disque. Sortie : un JSON (état =
UIDVALIDITY + dernier UID, compteurs, liste des actions SANS contenu : uid, couleur, dossier, mots-clés).

- Seule INBOX est lue, seulement au-delà du dernier UID vu ; premier passage : les seuls messages arrivés APRÈS la
  déclaration de la boîte (`depuis`, INTERNALDATE), sans date connue : aucun (point de départ posé). Lecture en
  BODY.PEEK[] bornée : rien n'est marqué lu. Un message qui porte déjà un mot-clé $SBX-* n'est pas refiltré.
- rspamd /checkv2 (couleur du lot 1, liens publicitaires du lot 3c, usurpation) ; les X-SBX-* venus de dehors sont
  retirés avant. Le plan (règles traduites du Sieve de la box, lib/mail/externes.py::plan_regles) choisit au plus UN
  dossier et des mots-clés.
- Mot-clé posé AVANT le déplacement (il voyage avec le message). Déplacement : MOVE (RFC 6851) si annoncé, sinon
  COPY + \\Deleted + UID EXPUNGE (UIDPLUS seulement : jamais un EXPUNGE nu qui effacerait d'autres messages marqués).
  Sans l'un ni l'autre, le message reste en place avec son mot-clé. OBSERVATION par défaut (AGENTS : une protection
  neuve démarre en observation) : sans `deplacer`, seuls les mots-clés sont posés, le dossier prévu est seulement
  journalisé. rspamd n'en garde rien : `Flags: no_log,no_stat` (ni historique, ni apprentissage Bayes).
  Dossier créé s'il manque ; « Junk » = le dossier
  \\Junk annoncé par le serveur (Gmail : [Gmail]/Spam).

Bibliothèque standard seulement (python3 -I dans le conteneur).
"""
from __future__ import annotations

import base64
import datetime as dt
import http.client
import imaplib
import ipaddress
import json
import re
import socket
import ssl
import sys
import time

# imaplib ne connaît pas encore UID MOVE (RFC 6851) : déclaré pour l'état SELECTED.
imaplib.Commands.setdefault("MOVE", ("SELECTED",))

PLAFONDS_DEFAUT = {"taille_max": 25 * 1024 * 1024, "max_passe": 200, "delai_s": 60, "budget_s": 600}
# Requête rspamd sans trace : no_log (ni journal ni historique, history_redis compris), no_stat (aucun classement ni
# apprentissage Bayes, autolearn compris). Rien du message ne reste sur la box.
FLAGS_SANS_TRACE = "no_log,no_stat"
RSPAMD = ("127.0.0.1", 11333)
COULEURS = ("vert", "bleu", "jaune", "orange", "rouge", "violet")
JUNK = "Junk"

RE_LIST = re.compile(rb'^\((?P<drapeaux>[^)]*)\) (?P<sep>"[^"]*"|NIL) (?P<nom>.+)$')
RE_TAILLE = re.compile(rb"RFC822\.SIZE (\d+)")
RE_DRAPEAUX = re.compile(rb"FLAGS \(([^)]*)\)")
RE_EXP = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9.-]{1,253}$")
RE_RECU_IP = re.compile(r"\[(?:IPv6:)?([0-9A-Fa-f:.]+)\]")
RE_MOT = re.compile(r"^\$[A-Za-z0-9-]{1,40}$")
# Pannes du chemin (pas du message) : arrêt sans avancer l'UID, le message sera repris au passage suivant.
CODES_SYSTEME = {"rspamd_indisponible", "connexion", "deplacement", "mot_cle"}


class ErreurReleve(Exception):
    """Erreur sans détail sensible : `code` seul remonte au panneau et à l'audit."""

    def __init__(self, code: str, auth: bool = False):
        super().__init__(code)
        self.code, self.auth = code, auth


# ─── Fonctions pures (testées) ───────────────────────────────────────────────
def mutf7(nom: str) -> str:
    """Nom de dossier en UTF-7 modifié (RFC 3501 § 5.1.3) : « À vérifier » -> « &AMA- v&AOk-rifier »."""
    out, tampon = [], []

    def vider():
        if tampon:
            b = base64.b64encode("".join(tampon).encode("utf-16-be")).decode("ascii").rstrip("=").replace("/", ",")
            out.append("&" + b + "-")
            tampon.clear()
    for c in nom:
        if 0x20 <= ord(c) <= 0x7E:
            vider()
            out.append("&-" if c == "&" else c)
        else:
            tampon.append(c)
    vider()
    return "".join(out)


def citer(nom: str) -> str:
    return '"' + mutf7(nom).replace("\\", "\\\\").replace('"', '\\"') + '"'


def _nom_imap(brut: bytes) -> str:
    n = brut.strip()
    if n.startswith(b'"') and n.endswith(b'"'):
        n = n[1:-1].replace(b'\\"', b'"').replace(b"\\\\", b"\\")
    return n.decode("ascii", "replace")


def dossier_junk(lignes_list: list) -> str | None:
    """Nom cité (UTF-7 modifié tel que renvoyé) du dossier \\Junk annoncé par LIST (SPECIAL-USE), ou None."""
    for ligne in lignes_list or []:
        if not isinstance(ligne, bytes):
            continue
        m = RE_LIST.match(ligne)
        if m and "\\junk" in {d.lower() for d in m.group("drapeaux").decode("ascii", "replace").split()}:
            n = _nom_imap(m.group("nom"))
            if not n or any(ord(c) < 0x20 or ord(c) == 0x7F for c in n):
                return None                               # nom douteux : repli sur « Junk »
            return '"' + n.replace("\\", "\\\\").replace('"', '\\"') + '"'    # déjà en UTF-7 modifié : recité tel quel
    return None


def uids_a_lire(etat_dossier: dict | None, uidvalidity: int, uids_serveur: list) -> tuple[list, bool]:
    """UID strictement au-delà du dernier vu, si UIDVALIDITY n'a pas bougé. Sinon (premier passage, boîte recréée) :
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


def ip_origine(brut: bytes, authserv: str | None) -> str | None:
    """Adresse du client vue par le MX du FOURNISSEUR, seulement si on sait la lire : le premier Authentication-Results
    (le plus haut, posé par le fournisseur) porte l'authserv-id connu du profil (gmail : mx.google.com), puis le premier
    Received « by <authserv-id> » donne l'adresse dans sa partie « from ». Sinon None : jamais l'IP du Received le plus
    haut au hasard (souvent une adresse interne du fournisseur, qui ferait passer SPF à un message forgé)."""
    if not authserv:
        return None
    a = authserv.lower()
    ar = valeur_entete(brut, "Authentication-Results") or ""
    if ar.split(";", 1)[0].strip().lower() != a:
        return None
    for c in _champs(_decouper(brut)[0]):
        if not c.lower().startswith(b"received:"):
            continue
        t = re.sub(r"\s+", " ", c.decode("utf-8", "replace"))
        m = re.search(r"\sby\s+(\S+)", t)
        if not m or m.group(1).lower().rstrip(".") != a:
            continue
        for cand in RE_RECU_IP.findall(t[:m.start()]):
            try:
                ip = ipaddress.ip_address(cand)
            except ValueError:
                continue
            return str(ip) if ip.is_global else None
        return None
    return None


def expediteur_enveloppe(brut: bytes) -> str:
    rp = valeur_entete(brut, "Return-Path") or ""
    m = re.fullmatch(r"\s*<([^<>\s]*)>\s*", rp)
    a = (m.group(1) if m else rp.strip()) or ""
    return a if RE_EXP.match(a) else ""


def entetes_rspamd(reponse: dict) -> dict:
    """En-têtes que rspamd AJOUTE (milter add_headers) : {nom en minuscules: valeur}. Rien n'est réécrit chez le
    fournisseur ; seules ces valeurs servent à la décision."""
    out = {}
    for nom, v in (((reponse or {}).get("milter") or {}).get("add_headers") or {}).items():
        for x in (v if isinstance(v, list) else [v]):
            val = x.get("value") if isinstance(x, dict) else x
            if val is not None:
                out.setdefault(str(nom).lower(), re.sub(r"\s+", " ", str(val)).strip())
    return out


def faits(brut: bytes, reponse: dict) -> dict:
    """Ce que voient les règles : couleur, raison publicitaire, spam (X-Spam-Status ou action rspamd), sujet."""
    h = entetes_rspamd(reponse)
    cc = h.get("x-sbx-couleur", "")
    m = re.match(r"(vert|bleu|jaune|orange|rouge|violet)\b", cc)
    action = str((reponse or {}).get("action") or "")
    spam = h.get("x-spam-status", "").lower().startswith("yes") or action in ("add header", "rewrite subject", "reject")
    return {"couleur": m.group(1) if m else None, "publicitaire": "raison=publicitaire" in cc, "spam": spam,
            "sujet": (valeur_entete(brut, "Subject") or "").lower()}


def evaluer(plan: list, f: dict) -> dict:
    """Premier dossier retenu (un message n'est qu'à un endroit chez le fournisseur), mots-clés cumulés ; `stop`
    arrête l'évaluation comme dans le Sieve global. Mot-clé $SBX-<couleur> toujours posé quand la couleur est connue."""
    dossier, mots = None, []
    if f.get("couleur") in COULEURS:
        mots.append("$SBX-" + f["couleur"])
    for r in plan or []:
        si = r.get("si") or {}
        if "couleurs" in si and f.get("couleur") not in si["couleurs"]:
            continue
        if "spam" in si and bool(f.get("spam")) != bool(si["spam"]):
            continue
        if "publicitaire" in si and bool(f.get("publicitaire")) != bool(si["publicitaire"]):
            continue
        if "sujet" in si and not any(m in f.get("sujet", "") for m in si["sujet"]):
            continue
        if r.get("mot") and RE_MOT.match(r["mot"]) and r["mot"] not in mots:
            mots.append(r["mot"])
        if r.get("dossier") and dossier is None:
            dossier = r["dossier"]
        if r.get("stop"):
            break
    return {"dossier": dossier, "mots": mots}


def plafonds(brut: dict | None) -> dict:
    p = dict(PLAFONDS_DEFAUT)
    for k, v in (brut or {}).items():
        if k in p and isinstance(v, int) and v >= 0:
            p[k] = v
    p["max_passe"] = max(1, min(p["max_passe"], 2000))
    p["taille_max"] = min(max(p["taille_max"], 1024), 100 * 1024 * 1024)
    return p


# ─── Effets (rspamd, IMAP) ───────────────────────────────────────────────────
def entetes_requete(brut: bytes, boite: str, authserv: str | None = None) -> dict:
    """En-têtes de /checkv2 : destinataire, IP et enveloppe d'origine, et Flags sans trace (historique, Bayes)."""
    entetes = {"Rcpt": boite, "Deliver-To": boite, "Hostname": "externe.secubox.invalid", "Pass": "all",
               "Flags": FLAGS_SANS_TRACE}
    ip = ip_origine(brut, authserv)
    if ip:
        entetes["IP"] = ip
    exp = expediteur_enveloppe(brut)
    if exp:
        entetes["From"] = exp
    return entetes


def depuis_epoch(v) -> float | None:
    try:
        return dt.datetime.fromisoformat(str(v).replace("Z", "+00:00")).timestamp() if v else None
    except ValueError:
        return None


def analyser(brut: bytes, boite: str, delai: int, authserv: str | None = None) -> dict:
    entetes = entetes_requete(brut, boite, authserv)
    c = http.client.HTTPConnection(*RSPAMD, timeout=delai)
    try:
        c.request("POST", "/checkv2", body=brut, headers=entetes)
        r = c.getresponse()
        corps = r.read()
        if r.status != 200:
            raise ErreurReleve("rspamd_indisponible")
        return json.loads(corps)
    except (OSError, ValueError, http.client.HTTPException) as exc:
        raise ErreurReleve("rspamd_indisponible") from exc
    finally:
        c.close()


def hote_public(host: str, port: int) -> None:
    """Profil IMAP libre : jamais une adresse littérale ni un nom qui résout en privé, bouclage, lien local, etc."""
    try:
        ipaddress.ip_address(host.strip("[]"))
        raise ErreurReleve("hote_interdit")
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ErreurReleve("connexion") from exc
    for info in infos:
        if not ipaddress.ip_address(info[4][0].split("%")[0]).is_global:
            raise ErreurReleve("hote_interdit")


def _ok(typ, code: str):
    if typ != "OK":
        raise ErreurReleve(code)


class Filtrage:
    def __init__(self, req: dict, imap_fabrique=None, analyser_fn=analyser, horloge=time.monotonic):
        self.req, self.p = req, plafonds(req.get("plafonds"))
        self.imap_fabrique = imap_fabrique or self._imap
        self.analyser, self.horloge = analyser_fn, horloge
        etat = req.get("etat") or {}
        self.etat = {"dossiers": dict(etat.get("dossiers") or {})}
        self.deplacer = req.get("deplacer") is True
        self.depuis = depuis_epoch(req.get("depuis"))
        self.res = {"filtres": 0, "deplaces": 0, "observes": 0, "anterieurs": 0, "deja": 0, "ignores_taille": 0, "echecs_message": 0, "couleurs": {},
                    "actions": [], "reste": False}
        self.junk, self.caps, self.mots_permis, self.crees = JUNK, set(), True, set()

    def _imap(self, host: str, port: int, delai: int):
        hote_public(host, port)
        ctx = ssl.create_default_context()          # vérification du certificat et du nom : jamais désactivée
        m = imaplib.IMAP4_SSL(host, port, ssl_context=ctx, timeout=delai)
        if not ipaddress.ip_address(m.sock.getpeername()[0].split("%")[0]).is_global:   # résolution changée entre-temps
            m.shutdown()
            raise ErreurReleve("hote_interdit")
        return m

    def executer(self) -> dict:
        imap = self.req.get("imap") or {}
        debut = self.horloge()
        try:
            m = self.imap_fabrique(imap.get("host", ""), int(imap.get("port", 993)), self.p["delai_s"])
        except (OSError, imaplib.IMAP4.error, ssl.SSLError) as exc:
            raise ErreurReleve("connexion") from exc
        try:
            try:
                if imap.get("oauth"):
                    # #4750 : Gmail par OAuth2 (SASL XOAUTH2), jeton d'accès rafraîchi par l'hôte. Une seule réponse :
                    # sur refus, Gmail renvoie un défi d'erreur, auquel on répond vide pour clore l'échange.
                    xoauth = ("user=" + str(imap.get("user", "")) + "\x01auth=Bearer " + str(imap["oauth"]) + "\x01\x01").encode()
                    envoye = []
                    m.authenticate("XOAUTH2", lambda _defi: b"" if envoye else (envoye.append(1) or xoauth))
                else:
                    m.login(imap.get("user", ""), imap.get("password", ""))
            except imaplib.IMAP4.error as exc:
                raise ErreurReleve("authentification", auth=True) from exc
            self.caps = {str(c).upper() for c in (getattr(m, "capabilities", ()) or ())}
            typ, lignes = m.list()
            self.junk = (dossier_junk(lignes) if typ == "OK" else None) or citer(JUNK)
            self._inbox(m, debut)
        finally:
            try:
                m.logout()
            except (OSError, imaplib.IMAP4.error):
                pass
        return {"ok": True, "etat": self.etat, **self.res}

    def _inbox(self, m, debut: float) -> None:
        typ, _ = m.select("INBOX")                        # lecture-écriture : MOVE et mots-clés ; BODY.PEEK ne marque rien
        _ok(typ, "dossier_inbox")
        typ, v = m.response("UIDVALIDITY")
        try:
            uidvalidity = int(v[0])
        except (TypeError, ValueError, IndexError):
            raise ErreurReleve("uidvalidity") from None
        typ, pf = m.response("PERMANENTFLAGS")
        pfs = b" ".join(x for x in (pf or []) if isinstance(x, bytes))
        self.mots_permis = not pf or pf == [None] or b"\\*" in pfs
        e = self.etat["dossiers"].get("INBOX")
        if e and e.get("uidvalidity") == uidvalidity:
            typ, d = m.uid("SEARCH", None, "UID %d:*" % (int(e.get("dernier_uid", 0)) + 1))
        elif self.depuis is not None:
            jour = dt.datetime.fromtimestamp(self.depuis, dt.timezone.utc)
            typ, d = m.uid("SEARCH", None, "SINCE", critere_depuis(0, jour))
        else:
            typ, d = m.uid("SEARCH", None, "ALL")
        _ok(typ, "recherche")
        uids = [int(x) for x in (d[0] or b"").split() if x.isdigit()] if d else []
        a_lire, rebase = uids_a_lire(e, uidvalidity, uids)
        if rebase:
            self.etat["dossiers"]["INBOX"] = e = {"uidvalidity": uidvalidity, "dernier_uid": 0}
            if self.depuis is None:                       # date inconnue : point de départ, rien d'ancien n'est filtré
                e["dernier_uid"] = max(uids, default=0)
                a_lire = []
        reste = self.p["max_passe"]
        for uid in a_lire:
            if reste <= 0 or self.horloge() - debut > self.p["budget_s"]:
                self.res["reste"] = True
                break
            try:
                reste -= self._message(m, uid)
            except ErreurReleve as exc:
                if exc.code in CODES_SYSTEME or exc.auth:
                    raise
                self.res["echecs_message"] += 1           # message illisible : laissé en place, on passe au suivant
            e["dernier_uid"] = max(int(e.get("dernier_uid", 0)), uid)

    def _message(self, m, uid: int) -> int:
        """1 si le message a compté dans le plafond, 0 s'il a été écarté (taille, déjà filtré)."""
        typ, d = m.uid("FETCH", str(uid), "(RFC822.SIZE FLAGS INTERNALDATE)")
        _ok(typ, "taille")
        meta = b" ".join(x if isinstance(x, bytes) else (x[0] if isinstance(x, tuple) else b"") for x in (d or []))
        if self.depuis is not None:
            arrivee = imaplib.Internaldate2tuple(meta)
            if arrivee is not None and time.mktime(arrivee) < self.depuis:
                self.res["anterieurs"] += 1               # arrivé avant la déclaration de la boîte : jamais touché
                return 0
        dr = RE_DRAPEAUX.search(meta)
        if dr and b"$sbx-" in dr.group(1).lower():
            self.res["deja"] += 1
            return 0
        t = RE_TAILLE.search(meta)
        if not t:
            raise ErreurReleve("taille_inconnue")
        if int(t.group(1)) > self.p["taille_max"]:
            self.res["ignores_taille"] += 1
            return 0
        typ, d = m.uid("FETCH", str(uid), "(BODY.PEEK[]<0.%d>)" % (self.p["taille_max"] + 1))
        _ok(typ, "lecture")
        brut = next((x[1] for x in d or [] if isinstance(x, tuple) and len(x) > 1), None)
        if brut is None:
            raise ErreurReleve("lecture")
        if len(brut) > self.p["taille_max"]:
            self.res["ignores_taille"] += 1
            return 0
        propre = retirer_entetes_sbx(brut)
        f = faits(propre, self.analyser(propre, self.req.get("boite", ""), self.p["delai_s"], self.req.get("authserv")))
        del brut, propre                                  # rien du contenu n'est gardé ni renvoyé
        dec = evaluer(self.req.get("plan") or [], f)
        self._appliquer(m, uid, dec)
        c = f["couleur"] or "inconnue"
        self.res["couleurs"][c] = self.res["couleurs"].get(c, 0) + 1
        self.res["filtres"] += 1
        return 1

    def _dossier_cible(self, nom: str) -> str:
        return self.junk if nom == JUNK else citer(nom)

    def _creer(self, m, cible: str) -> None:
        if cible in self.crees:
            return
        typ, _ = m.create(cible)                          # NO « existe déjà » : sans effet
        if typ == "OK":
            m.subscribe(cible)
        self.crees.add(cible)

    def _appliquer(self, m, uid: int, dec: dict) -> None:
        action = {"uid": uid, "dossier": None, "mots": []}
        mots = [x for x in dec.get("mots") or [] if RE_MOT.match(x)]
        if mots and self.mots_permis:
            typ, _ = m.uid("STORE", str(uid), "+FLAGS.SILENT", "(" + " ".join(mots) + ")")
            _ok(typ, "mot_cle")
            action["mots"] = mots
        if dec.get("dossier") and not self.deplacer:
            action["prevu"] = dec["dossier"]              # observation : dossier seulement journalisé
            self.res["observes"] += 1
        elif dec.get("dossier"):
            cible = self._dossier_cible(dec["dossier"])
            try:
                cible = self._deplacer(m, uid, cible)
            except ErreurReleve:
                # Déplacement manqué : mot-clé retiré, sinon le message passerait pour « déjà filtré » au prochain passage.
                if action["mots"]:
                    m.uid("STORE", str(uid), "-FLAGS.SILENT", "(" + " ".join(action["mots"]) + ")")
                raise
            if cible is None:
                action["refus"] = "deplacement_non_supporte"
            else:
                action["dossier"] = dec["dossier"]
                self.res["deplaces"] += 1
        if action["mots"] or action["dossier"] or action.get("refus") or action.get("prevu"):
            self.res["actions"].append(action)

    def _deplacer(self, m, uid: int, cible: str) -> str | None:
        """MOVE, sinon COPY + \\Deleted + UID EXPUNGE (UIDPLUS) ; None si le serveur n'offre ni l'un ni l'autre."""
        if "MOVE" not in self.caps and "UIDPLUS" not in self.caps:
            return None
        self._creer(m, cible)
        if "MOVE" in self.caps:
            typ, _ = m.uid("MOVE", str(uid), cible)
            _ok(typ, "deplacement")
        else:
            typ, _ = m.uid("COPY", str(uid), cible)
            _ok(typ, "deplacement")
            typ, _ = m.uid("STORE", str(uid), "+FLAGS.SILENT", "(\\Deleted)")
            _ok(typ, "deplacement")
            typ, _ = m.uid("EXPUNGE", str(uid))
            _ok(typ, "deplacement")
        return cible


def main() -> int:
    try:
        req = json.load(sys.stdin)
    except ValueError:
        print(json.dumps({"ok": False, "erreur": "entree_illisible"}))
        return 2
    r = Filtrage(req)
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
