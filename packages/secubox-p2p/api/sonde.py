# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4562 — preuve ACTIVE d'endpoint public par sonde UDP marquée.

Constat (07/12) : gk1, derrière un routeur qui traduit le port SOURCE sortant, est vu par le maître depuis
82.65.224.119:59631 ; la preuve « port vu = port d'écoute » échoue alors que l'ENTRÉE 82.65.224.119:51822 marche.

Déroulé (logique pure ici ; ni réseau, ni fichier, ni horloge, sauf les petites fonctions d'E/S nommées) :
  1. chaque box déclare son endpoint public CANDIDAT (IP WAN constatée + port d'écoute wg-mesh) au maître, par
     POST /master-link/sonde (garde pair existante : en-tête X-SecuBox-Pair de l'écouteur 7331 + adresse maillée) ;
  2. le maître (seul émetteur au début), s'il est sur un AUTRE site, attribue un jeton aléatoire par cycle et envoie au
     plus une sonde toutes les 5 min par cible : charge = MARQUEUR (8 octets) + jeton (8 octets). Aucun secret ;
  3. la cible compte la sonde par une règle nftables de SA table (inet secubox_p2p_sonde) qui la JETTE avant
     WireGuard ; aucun port ouvert (le port wg est déjà accepté) ;
  4. la cible renvoie « reçu jeton X » au cycle suivant ; prouvé = jeton courant reçu dans les 10 min de son émission.
     Publié comme endpoint_public, preuve « sonde », horodatage. La preuve « port » (#4562 étape 1) reste valable.
"""
import ipaddress
import json
import re
import os
import secrets
import subprocess
import tempfile
from typing import Any, Dict, List, Optional, Tuple

MARQUEUR = b"SBXSONDE"                    # 8 octets ; un message WireGuard commence par 0x01..0x04 puis 3 zéros
OCTETS_JETON = 8
INTERVALLE_MIN_S = 300                     # au plus une sonde toutes les 5 min par cible
PREMIER_ENVOI_APRES_S = 90                 # laisse à la cible un cycle pour poser la règle du nouveau jeton
VALIDITE_JETON_S = 600                     # jeton reçu dans les 10 min de son émission
PREUVE_VALIDITE_S = 1800                   # une preuve publiée vit 30 min sans renouvellement
IP_PUBLIQUE_AGE_MAX_S = 1800
TABLE_NFT = "secubox_p2p_sonde"
COMPTEUR_JETON, COMPTEUR_MARQUEES = "sonde_jeton", "sonde_marquees"
PREUVE_SONDE, PREUVE_PORT = "sonde", "port"
SITE_MAITRE = "maitre"

SONDES_CHEMIN = "/var/lib/secubox/p2p/sondes.json"              # maître : cibles, jetons, preuves (API)
ENVOIS_CHEMIN = "/var/lib/secubox/p2p/sonde-envois.json"         # maître : dernier envoi par cible (émetteur)
IP_PUBLIQUE_CHEMIN = "/var/lib/secubox/p2p/ip-publique.json"     # toute box : IP WAN constatée
ATTENDUE_CHEMIN = "/var/lib/secubox/p2p/sonde-attendue.json"     # cible : jeton à compter (écrit par le pair)
RECUES_CHEMIN = "/run/secubox/p2p/sonde-recues.json"             # cible : jetons comptés (écrit par root)
DROPIN_NFT = "/etc/nftables.d/secubox-p2p-sonde.nft"

_JETON = re.compile(r"[0-9a-f]{16}")
_ENDPOINT = re.compile(r"([0-9]{1,3}(?:\.[0-9]{1,3}){3}):([0-9]{1,5})")


# --- valeurs ----------------------------------------------------------------------------------------------------------

def nouveau_jeton() -> str:
    return secrets.token_hex(OCTETS_JETON)


def jeton_valide(valeur: Any) -> bool:
    return isinstance(valeur, str) and _JETON.fullmatch(valeur) is not None


def charge(jeton: str) -> bytes:
    """Charge UDP de la sonde : 16 octets, sans secret."""
    if not jeton_valide(jeton):
        raise ValueError("jeton invalide")
    return MARQUEUR + bytes.fromhex(jeton)


def ip_publique(valeur: Any) -> Optional[str]:
    """IPv4 joignable sur Internet (ni privée, ni CGNAT, ni réservée, ni multidiffusion), sinon None."""
    if not isinstance(valeur, str):
        return None
    try:
        ip = ipaddress.IPv4Address(valeur)
    except ValueError:
        return None
    return str(ip) if ip.is_global and not ip.is_multicast else None


def candidat_valide(valeur: Any) -> Optional[Tuple[str, int]]:
    """(ip, port) d'un candidat « a.b.c.d:port » à IP publique, sinon None."""
    if not isinstance(valeur, str):
        return None
    m = _ENDPOINT.fullmatch(valeur)
    if not m:
        return None
    ip, port = ip_publique(m.group(1)), int(m.group(2))
    if ip is None or not 1 <= port <= 65535:
        return None
    return ip, port


def candidat(ip_wan: Any, port_ecoute: Any) -> Optional[str]:
    """Endpoint candidat déclaré par une box : son IP WAN constatée + son port d'écoute wg-mesh."""
    ip = ip_publique(ip_wan)
    if ip is None or isinstance(port_ecoute, bool) or not isinstance(port_ecoute, int) or not 1 <= port_ecoute <= 65535:
        return None
    return f"{ip}:{port_ecoute}"


def meme_site(candidat_ip: Optional[str], site_vu: Optional[str], ip_wan_locale: Optional[str]) -> bool:
    """Vrai si la cible est (ou peut être) sur le site de l'émetteur : alors PAS de sonde.
    Site vu inconnu -> considéré même site (prudence : on ne sonde pas à l'aveugle)."""
    if site_vu is None or site_vu == SITE_MAITRE:
        return True
    return ip_wan_locale is not None and (candidat_ip == ip_wan_locale or site_vu == ip_wan_locale)


# --- maître : déclaration d'une box, confirmation, preuve -------------------------------------------------------------

def etat_vide() -> Dict[str, Any]:
    return {"cibles": {}, "preuves": {}}


def normaliser_etat(doc: Any) -> Dict[str, Any]:
    if not isinstance(doc, dict):
        return etat_vide()
    cibles = doc.get("cibles") if isinstance(doc.get("cibles"), dict) else {}
    preuves = doc.get("preuves") if isinstance(doc.get("preuves"), dict) else {}
    return {"cibles": {k: v for k, v in cibles.items() if isinstance(v, dict)},
            "preuves": {k: v for k, v in preuves.items() if isinstance(v, dict)}}


def declarer(etat: Any, cle: str, nom: str, candidat_declare: Any, recus: Any, site_vu: Optional[str],
             ip_wan_locale: Optional[str], maintenant: float, generer=nouveau_jeton
             ) -> Tuple[Dict[str, Any], Dict[str, Any], List[Dict[str, str]]]:
    """Traite la déclaration d'une box (clé déjà authentifiée par l'appelant).

    Rend (nouvel état, réponse à la box, événements d'audit). Un jeton reçu ne prouve que s'il est le jeton COURANT de
    cette cible et qu'il a été reçu dans les VALIDITE_JETON_S de son émission ; tout autre jeton (faux, d'une autre
    cible, périmé) ne prouve rien. Même site ou candidat invalide -> plus de cible, pas de jeton."""
    etat = normaliser_etat(etat)
    evenements: List[Dict[str, str]] = []
    cible = etat["cibles"].get(cle)
    recus = [j for j in recus if jeton_valide(j)][:8] if isinstance(recus, list) else []
    if recus and cible is not None:
        emis = cible.get("emis_a")
        courant_frais = (jeton_valide(cible.get("jeton")) and isinstance(emis, (int, float))
                         and 0 <= maintenant - emis <= VALIDITE_JETON_S)
        if courant_frais and cible["jeton"] in recus:
            ancienne = etat["preuves"].get(cle) or {}
            etat["preuves"][cle] = {"endpoint_public": cible["candidat"], "preuve": PREUVE_SONDE,
                                    "prouve_a": int(maintenant)}
            if ancienne.get("endpoint_public") != cible["candidat"] or not preuve_fraiche(ancienne, maintenant):
                evenements.append({"pair": nom, "resultat": "prouve", "endpoint": cible["candidat"]})
        else:
            evenements.append({"pair": nom, "resultat": "jeton_refuse"})
    elif recus:
        evenements.append({"pair": nom, "resultat": "jeton_refuse"})

    c = candidat_valide(candidat_declare)
    motif = None
    if c is None:
        motif = "candidat invalide"
    elif meme_site(c[0], site_vu, ip_wan_locale):
        motif = "même site : pas de sonde"
    elif c[0] != site_vu:
        # on ne sonde que l'adresse d'où la box parle réellement : jamais une adresse tierce déclarée
        motif = "candidat différent de l'adresse vue par le maître"
    if motif is not None:
        etat["cibles"].pop(cle, None)
        return etat, {"jeton": None, "motif": motif}, evenements
    texte = f"{c[0]}:{c[1]}"
    emis = (cible or {}).get("emis_a")
    a_renouveler = (cible is None or cible.get("candidat") != texte or not jeton_valide(cible.get("jeton"))
                    or not isinstance(emis, (int, float)) or not 0 <= maintenant - emis <= VALIDITE_JETON_S)
    if a_renouveler:
        cible = {"nom": nom, "candidat": texte, "jeton": generer(), "emis_a": int(maintenant)}
        etat["cibles"][cle] = cible
    return etat, {"jeton": cible["jeton"], "motif": None}, evenements


def preuve_fraiche(preuve: Any, maintenant: float) -> bool:
    if not isinstance(preuve, dict):
        return False
    t = preuve.get("prouve_a")
    return isinstance(t, (int, float)) and not isinstance(t, bool) and 0 <= maintenant - t <= PREUVE_VALIDITE_S


def preuve_publiable(etat: Any, cle: str, maintenant: float) -> Dict[str, Any]:
    """{endpoint_public, preuve: "sonde", prouve_a} si la box a prouvé son endpoint par sonde il y a moins de 30 min."""
    p = normaliser_etat(etat)["preuves"].get(cle)
    if not preuve_fraiche(p, maintenant) or candidat_valide(p.get("endpoint_public")) is None:
        return {}
    return {"endpoint_public": p["endpoint_public"], "preuve": PREUVE_SONDE, "prouve_a": int(p["prouve_a"])}


def a_sonder(etat: Any, envois: Any, maintenant: float, ip_wan_locale: Optional[str] = None
             ) -> List[Dict[str, Any]]:
    """Sondes dues : jeton frais émis depuis au moins PREMIER_ENVOI_APRES_S, dernier envoi à cette cible il y a au moins
    INTERVALLE_MIN_S (quel que soit le jeton). Jamais vers sa propre IP WAN."""
    envois = envois if isinstance(envois, dict) else {}
    dues = []
    for cle, c in sorted(normaliser_etat(etat)["cibles"].items()):
        cand = candidat_valide(c.get("candidat"))
        emis = c.get("emis_a")
        if cand is None or not jeton_valide(c.get("jeton")) or not isinstance(emis, (int, float)):
            continue
        if cand[0] == ip_wan_locale or not PREMIER_ENVOI_APRES_S <= maintenant - emis <= VALIDITE_JETON_S:
            continue
        dernier = (envois.get(cle) or {}).get("envoye_a") if isinstance(envois.get(cle), dict) else None
        if isinstance(dernier, (int, float)) and 0 <= maintenant - dernier < INTERVALLE_MIN_S:
            continue
        dues.append({"cle": cle, "nom": c.get("nom"), "ip": cand[0], "port": cand[1], "jeton": c["jeton"]})
    return dues


# --- cible : règle nftables et compteurs -------------------------------------------------------------------------------

def regles_nft(port: int, jeton: Optional[str]) -> str:
    """Table PROPRE au module (inet secubox_p2p_sonde), recréée d'un bloc (`table {}` puis `delete table` : aucune
    autre table touchée). Chaîne input en priorité filter - 5, politique ACCEPT (n'ouvre ni ne ferme rien d'autre).
    Compte et JETTE les seuls paquets UDP vers le port wg dont la charge commence par le marqueur : un paquet
    WireGuard (type 1..4 au premier octet) ne peut pas correspondre."""
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("port invalide")
    marqueur = "0x" + MARQUEUR.hex()
    lignes = [
        "# SecuBox p2p — sondes d'endpoint public (#4562). Écrit par sbx-mesh-sonde-cible : ne pas éditer.",
        f"table inet {TABLE_NFT} {{}}",
        f"delete table inet {TABLE_NFT}",
        f"table inet {TABLE_NFT} {{",
        f"    counter {COMPTEUR_JETON} {{}}",
        f"    counter {COMPTEUR_MARQUEES} {{}}",
        "    chain input {",
        "        type filter hook input priority filter - 5; policy accept;",
    ]
    if jeton is not None:
        if not jeton_valide(jeton):
            raise ValueError("jeton invalide")
        lignes.append(f"        udp dport {port} @th,64,64 {marqueur} @th,128,64 0x{jeton} "
                      f"counter name {COMPTEUR_JETON} drop")
    lignes += [
        f"        udp dport {port} @th,64,64 {marqueur} counter name {COMPTEUR_MARQUEES} drop",
        "    }",
        "}",
        "",
    ]
    return "\n".join(lignes)


def paquets_compteur(doc: Any, nom: str) -> int:
    """Paquets d'un compteur nommé dans la sortie `nft -j list counter …` ; 0 si absent ou illisible."""
    if not isinstance(doc, dict) or not isinstance(doc.get("nftables"), list):
        return 0
    for objet in doc["nftables"]:
        c = objet.get("counter") if isinstance(objet, dict) else None
        if isinstance(c, dict) and c.get("name") == nom and c.get("table") == TABLE_NFT:
            n = c.get("packets")
            return n if isinstance(n, int) and not isinstance(n, bool) and n > 0 else 0
    return 0


def recues_fraiches(doc: Any, maintenant: float) -> List[str]:
    """Jetons comptés par la cible il y a moins de VALIDITE_JETON_S (fichier root {jeton: recu_a})."""
    if not isinstance(doc, dict) or not isinstance(doc.get("recues"), dict):
        return []
    return sorted(j for j, t in doc["recues"].items()
                  if jeton_valide(j) and isinstance(t, (int, float)) and 0 <= maintenant - t <= VALIDITE_JETON_S)


# --- E/S minimales ---------------------------------------------------------------------------------------------------

def constater_ip_publique(delai_s: int = 5) -> Optional[str]:
    """IP WAN constatée, par le même service que l'API (get_wan_ip : api.ipify.org). None si indisponible."""
    try:
        r = subprocess.run(["curl", "-s", "--proto", "=https", "--connect-timeout", "3", "-m", str(delai_s),
                            "https://api.ipify.org"], check=True, timeout=delai_s + 2, capture_output=True, text=True)
    except (OSError, subprocess.SubprocessError):
        return None
    return ip_publique(r.stdout.strip())


def lire_json(chemin: str) -> Any:
    try:
        with open(chemin, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def ecrire_json(chemin: str, doc: Any, mode: int = 0o640, gid: Optional[int] = None) -> None:
    """Écriture atomique (temporaire du même dossier, fchmod, fsync, rename) : un lecteur ne voit jamais un JSON partiel.
    gid : groupe posé sur le DESCRIPTEUR avant le renommage (jamais un chown par chemin, qui suivrait un lien)."""
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(chemin) or ".", prefix=".sonde-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            if gid is not None:
                os.fchown(f.fileno(), -1, gid)
            os.fchmod(f.fileno(), mode)
            json.dump(doc, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, chemin)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def ip_constatee(doc: Any, maintenant: float) -> Optional[str]:
    """IP WAN du fichier {ip, constate_a} si constatée il y a moins de IP_PUBLIQUE_AGE_MAX_S, sinon None."""
    if not isinstance(doc, dict):
        return None
    t = doc.get("constate_a")
    if not isinstance(t, (int, float)) or isinstance(t, bool) or not 0 <= maintenant - t <= IP_PUBLIQUE_AGE_MAX_S:
        return None
    return ip_publique(doc.get("ip"))
