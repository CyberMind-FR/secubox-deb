# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""secubox_unbound.listes — les listes DNS de webfilter, adblock et adult compilées en UN fichier à étiquettes (#3205).

POURQUOI. Chaque générateur posait sa propre configuration : webfilter recopiait toute sa liste dans CHAQUE vue (399 194
zones deux fois sur gk2 pour une seule dérogation), adult écrivait une dérogation par zone et par client exempté (383 980
lignes pour 5 clients), et 416 000 domaines figuraient dans deux listes. Unbound chargeait 1,9 million d'entrées (743 Mo)
quand 734 000 suffisent (387 Mo), mesuré au banc sur gk1 avec la configuration réelle de gk2, à décisions IDENTIQUES sur
145 530 questions et 27 classes de clients.

COMMENT. Une classe de clients = un bloc d'adresses qui porte une politique (`access-control`, `access-control-view`,
cible d'une dérogation). Pour chaque domaine, on calcule l'ensemble des classes qui le voient bloqué selon la sémantique
ACTUELLE d'Unbound, mesurée au banc :
  - la vue d'abord ; dans une vue `view-first`, une zone `transparent` ne tranche pas (Unbound continue vers le global) ;
  - sinon la zone globale la plus spécifique, avec sa dérogation `local-zone-override` pour ce client.
Les domaines de même ensemble partagent une étiquette ; un domaine bloqué pour toutes les classes n'en porte aucune. Une
exception sous un parent bloqué devient `access-control-tag-action … always_transparent`. Un sous-domaine n'est retiré
que si, pour chaque classe, son plus proche parent applicable donne la même réponse.

Les vues et fichiers qui ne sont pas des sources (TV d'ad-guard, dns-lan, routeur…) restent tels quels : ils ne servent
qu'au calcul. STDLIB SEULEMENT, aucun effet de bord : appelé par un service root sous AppArmor."""
from __future__ import annotations

import contextlib
import hashlib
import json
import io
import ipaddress
import os
import re
import stat
import sys
import time
from collections import defaultdict
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

SOURCES_CONNUES = ("93-secubox-webfilter.conf", "95-secubox-adblock.conf", "96-secubox-adult.conf")
SORTIE = "92-secubox-listes.conf"
BLOQUANTS = {"always_nxdomain", "static", "always_refuse", "refuse", "deny", "always_null"}
TRAVERSANTS = {"transparent", "typetransparent"}       # dans une vue view-first : ne tranchent pas (banc)
# Autorisés par Unbound sans qu'aucun fichier ne le dise (acl_list_apply_cfg) : des classes comme les autres, jamais redéclarées.
DEFAUTS_UNBOUND = ("127.0.0.0/8", "::1/128", "::ffff:7f00:1/128")

_LZ = re.compile(r'local-zone:\s*"([^"]+)"\s+([a-z_]+)$')
_OV = re.compile(r'local-zone-override:\s*"([^"]+)"\s+(\S+)\s+([a-z_]+)$')
_ACV = re.compile(r'access-control-view:\s*(\S+)\s+"?([A-Za-z0-9_.-]+)"?$')
_AC = re.compile(r"access-control:\s*(\S+)\s+([a-z_]+)$")
_NAME = re.compile(r'name:\s*"?([^"\s]+)"?$')
_VIEW_FIRST = re.compile(r"view-first:\s*(yes|no)")
_NOM_ZONE = re.compile(r"[a-z0-9_.-]{1,253}|\.")
# FORME COMPACTE d'une source (#3893) : des directives propres à SecuBox, jamais vues par Unbound (le compilateur les lit,
# `developper` les déplie en mode direct). Un ancien secubox-core les refuse bruyamment (directive non reprise) au lieu
# de les ignorer : une exemption n'est jamais perdue en silence.
#   server:  `secubox-derogation-zone: "<d>."`  nom dérogé sans être déclaré ici (sa zone est dans une autre source) ;
#            `secubox-derogation: <bloc> <type>` ≡ `local-zone-override: "<z>." <bloc> <type>` pour CHAQUE `local-zone`
#            et `secubox-derogation-zone` du `server:` de ce fichier, dans l'ordre des noms (exemptions adultes : une
#            ligne par adresse au lieu d'une par domaine et par adresse) ; elle suit toutes les zones du fichier.
#   section `secubox-ensemble:` + `name: "<e>"` + des `local-zone:` : un ensemble de zones nommé, déclaré avant usage ;
#   view:    `secubox-ensemble: "<e>"` ≡ les `local-zone:` de l'ensemble recopiées dans la vue (filtre web : les zones
#            communes à plusieurs vues ne sont écrites qu'une fois).
_DZ = re.compile(r'secubox-derogation-zone:\s*"([^"]+)"$')
_DG = re.compile(r"secubox-derogation:\s*(\S+)\s+([a-z_]+)$")
_ENS = re.compile(r'secubox-ensemble:\s*"([A-Za-z0-9_.-]{1,64})"$')
# `\s*` : un blanc Unicode d'indentation (strip() de `lire` l'ôte aussi) ne cache pas une directive compacte (relecture #3893).
_COMPACT = re.compile(r"^\s*secubox-(derogation|derogation-zone|ensemble):", re.M)
_NOM_ENSEMBLE = re.compile(r"[A-Za-z0-9_.-]{1,64}")
_SECTIONS_SOURCE = ("server", "view", "secubox-ensemble")
# Chaque directive compacte n'a de sens que dans la source de son générateur (relecture #3893) : refusée ailleurs.
_FICHIER_DEROGATION = "96-secubox-adult.conf"
_FICHIER_ENSEMBLE = "93-secubox-webfilter.conf"
_DIRECTIVES_DEROGATION = ("secubox-derogation-zone:", "secubox-derogation:")
# Plafond de la forme compacte : quelques lignes valent des millions d'entrées. MAX_SOURCE borne le fichier, ceci borne ce
# qu'il déplie (dérogations × zones, zones recopiées par les ensembles), par fichier. gk2 : ~1,5 million (relecture #3893).
MAX_DEPLIES = 8_000_000
# Ce qu'une SOURCE peut contenir. Toute autre directive est refusée : rien ne se perd en silence.
_PERMIS_SOURCE = ("local-zone:", "local-zone-override:", "access-control-view:", "name:", "view-first:",
                  "secubox-derogation-zone:", "secubox-derogation:", "secubox-ensemble:")
_DIRECTIVE = re.compile(r"[a-z-]{1,40}")              # ce qu'un message d'erreur cite d'une ligne : jamais le reste (relecture #3205)
MAX_SOURCE = 512 * 1024 * 1024                        # 42 Mo pour webfilter sur gk2
_ACTIONS_FERMEES = ("deny", "refuse")                 # le client n'est pas servi : ses étiquettes ne servent à rien


class ErreurListes(ValueError):
    """Une source illisible ou porteuse d'une directive que le compilateur ne sait pas reprendre."""


def bloc(b: str) -> str:
    """Forme canonique d'un bloc d'adresses (« 192.168.1.3 » et « 192.168.1.3/32 » sont la même classe)."""
    return str(ipaddress.ip_network(b, strict=False))


def _nom(z: str) -> str:
    """Nom de zone canonique, PARTAGÉ (sys.intern) : le même domaine dans deux listes et deux vues n'occupe qu'une
    chaîne (mesuré : 963 Mo de pic sur la configuration de gk2 sans partage)."""
    z = z.strip().lower().rstrip(".")
    return sys.intern(z or ".")


def _parents(d: str):
    if d == ".":
        return
    p = d.split(".")
    for i in range(1, len(p)):
        yield ".".join(p[i:])
    yield "."


class Config:
    """Ce qu'Unbound charge de ces fichiers, et d'où vient chaque zone."""

    def __init__(self):
        self.zones: Dict[str, str] = {}                       # zone globale -> type (la première lue gagne, comme Unbound)
        self.zones_sources: set = set()                       # zones globales venues d'une SOURCE (les autres : contexte)
        self.zones_contexte: set = set()                      # zones globales DÉCLARÉES par un fichier de contexte (#4591)
        self.ov_par_bloc: Dict[str, Dict[str, str]] = defaultdict(dict)   # bloc -> zone -> type (dérogations)
        self.ov_contexte: set = set()                         # zones dérogées par un fichier de CONTEXTE (TV) : jamais retirées
        self.vues: Dict[str, dict] = {}                       # nom -> {first, zones, fichier}
        self.acv: Dict[str, Tuple[str, str]] = {}             # bloc -> (vue, fichier)
        self.acl: Dict[str, str] = {}                         # bloc -> action d'access-control (le premier gagne, comme Unbound)
        self.conflits_vue: set = set()                        # blocs vus par une source ET par le contexte
        self.allow: List[str] = []


def _directive(s: str) -> str:
    m = _DIRECTIVE.match(s)
    return m.group(0) if m else "?"


def _ouvrir_source(f: Path):
    """Une source est lue SANS suivre de lien, doit être un fichier ordinaire du compte qui compile, et plafonnée : un lien
    vers /etc/shadow ne devient ni une « source » ni un message d'erreur (relecture #3205)."""
    try:
        fd = os.open(f, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as e:
        raise ErreurListes(f"{f.name} : illisible ou lien symbolique ({e.strerror})") from None
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_size > MAX_SOURCE:
        os.close(fd)
        raise ErreurListes(f"{f.name} : pas un fichier ordinaire du service, ou trop gros")
    return os.fdopen(fd, encoding="utf-8", errors="replace")


def lire_source(f: Path) -> str:
    """Le texte d'une source, lu UNE fois par `_ouvrir_source` (sans lien, du compte qui compile, plafonné) : le mode direct
    valide et déplie ce même texte, sans seconde lecture qui suivrait un lien (relecture #3893)."""
    with _ouvrir_source(Path(f)) as fh:
        return fh.read(MAX_SOURCE + 1)


def lire_texte(nom: str, texte: str) -> Config:
    """`lire` d'une source déjà lue (`lire_source`) : mêmes contrôles, même découpage en lignes (sur « \\n » seul)."""
    cfg = Config()
    _lire_flux(cfg, nom, io.StringIO(texte), True, {nom})
    return cfg


def _zone_source(nom: str, ou: str) -> str:
    """Nom canonique d'une zone de SOURCE, refusé hors de `_NOM_ZONE` (relecture #3893 : jamais un caractère que la
    sortie ou le dépliage recopieraient tel quel)."""
    z = _nom(nom)
    if not _NOM_ZONE.fullmatch(z):
        raise ErreurListes(f"{ou} : nom de zone invalide")
    return z


def _bloc_lu(b: str, ou: str) -> str:
    try:
        return bloc(b)
    except ValueError:
        raise ErreurListes(f"{ou} : bloc d'adresses invalide") from None


def lire(fichiers: Iterable[Path], sources: Iterable[str] = SOURCES_CONNUES) -> Config:
    """Lit les fichiers EN FLUX (les listes pèsent ~40 Mo chacune). Les fichiers dont le nom est une source sont
    contrôlés : une directive hors de `_PERMIS_SOURCE` lève ErreurListes."""
    cfg, sources = Config(), set(sources)
    for f in sorted(fichiers, key=lambda p: Path(p).name):
        f = Path(f)
        est_source = f.name in sources
        with (_ouvrir_source(f) if est_source else f.open(encoding="utf-8", errors="replace")) as fh:
            _lire_flux(cfg, f.name, fh, est_source, sources)
    return cfg


def _lire_flux(cfg: Config, nom_fichier: str, fh, est_source: bool, sources: set) -> None:
    """Les lignes d'un fichier (itérateur de lignes terminées par « \\n »), versées dans `cfg`."""
    section, vue = None, None
    zones_fichier: List[str] = []             # noms du `server:` de ce fichier (cible de `secubox-derogation`)
    noms_derogation: Optional[List[str]] = None   # calculés une fois, au premier `secubox-derogation`
    deplies = 0                               # entrées dépliées par la forme compacte (plafond MAX_DEPLIES)
    ensembles: Dict[str, Dict[str, str]] = {}  # ensembles de zones de ce fichier
    ens = None
    for n, ligne in enumerate(fh, 1):
        s = ligne.strip()
        if not s or s.startswith("#"):
            continue
        ou = f"{nom_fichier}:{n}"
        if not ligne[:1].isspace() and s.endswith(":") and re.fullmatch(r"[a-z-]+:", s):
            section, vue, ens = s[:-1], None, None
            if est_source and section not in _SECTIONS_SOURCE:
                raise ErreurListes(f"{ou} : section « {_directive(section)} » non reprise par le compilateur")
            if est_source and section == "secubox-ensemble" and nom_fichier != _FICHIER_ENSEMBLE:
                raise ErreurListes(f"{ou} : secubox-ensemble réservé à {_FICHIER_ENSEMBLE}")
            continue
        if est_source and not s.startswith(_PERMIS_SOURCE):
            raise ErreurListes(f"{ou} : directive non reprise par le compilateur : {_directive(s)}")
        if est_source and s.startswith(_DIRECTIVES_DEROGATION) and nom_fichier != _FICHIER_DEROGATION:
            raise ErreurListes(f"{ou} : {_directive(s)} réservé à {_FICHIER_DEROGATION}")
        if est_source and s.startswith("secubox-ensemble:") and nom_fichier != _FICHIER_ENSEMBLE:
            raise ErreurListes(f"{ou} : secubox-ensemble réservé à {_FICHIER_ENSEMBLE}")
        reconnue = True
        if section == "secubox-ensemble" and est_source:
            m = _NAME.match(s)
            if m and ens is None:
                if m.group(1) in ensembles or not _NOM_ENSEMBLE.fullmatch(m.group(1)):
                    raise ErreurListes(f"{ou} : ensemble déjà déclaré ou nom invalide")
                ens = ensembles[m.group(1)] = {}
            elif (m := _LZ.match(s)) and ens is not None:
                ens.setdefault(_zone_source(m.group(1), ou), sys.intern(m.group(2)))
            else:
                reconnue = False
        elif section == "view":
            m = _NAME.match(s)
            if m and vue is None:
                vue = m.group(1)
                cfg.vues[vue] = {"first": False, "zones": {}, "fichier": nom_fichier}
            elif (m := _VIEW_FIRST.fullmatch(s)) and vue:  # « view-first: yes include: … » : refusé (relecture #3205)
                cfg.vues[vue]["first"] = m.group(1) == "yes"
            elif (m := _LZ.match(s)) and vue:
                z = _zone_source(m.group(1), ou) if est_source else _nom(m.group(1))
                cfg.vues[vue]["zones"].setdefault(z, sys.intern(m.group(2)))
            elif est_source and (m := _ENS.match(s)) and vue:
                if m.group(1) not in ensembles:
                    raise ErreurListes(f"{ou} : ensemble inconnu (il se déclare avant la vue qui l'emploie)")
                deplies += len(ensembles[m.group(1)])
                if deplies > MAX_DEPLIES:
                    raise ErreurListes(f"{ou} : forme compacte trop grande une fois dépliée")
                zv = cfg.vues[vue]["zones"]
                for z, t in ensembles[m.group(1)].items():      # la première déclaration gagne, comme des lignes recopiées
                    zv.setdefault(z, t)
            else:
                reconnue = False
        elif section != "server":
            reconnue = False
        elif est_source and (m := _DZ.match(s)):
            if noms_derogation is not None:
                raise ErreurListes(f"{ou} : nom dérogé après une dérogation")
            zones_fichier.append(_zone_source(m.group(1), ou))
        elif est_source and (m := _DG.match(s)):
            if noms_derogation is None:
                noms_derogation = _ordre_noms(zones_fichier)
            deplies += len(noms_derogation)
            if deplies > MAX_DEPLIES:
                raise ErreurListes(f"{ou} : forme compacte trop grande une fois dépliée")
            t = sys.intern(m.group(2))
            cfg.ov_par_bloc[sys.intern(_bloc_lu(m.group(1), ou))].update(dict.fromkeys(noms_derogation, t))
        elif (m := _OV.match(s)):
            z = _nom(m.group(1))
            cfg.ov_par_bloc[sys.intern(_bloc_lu(m.group(2), ou))][z] = sys.intern(m.group(3))
            if not est_source:
                cfg.ov_contexte.add(z)
        elif (m := _LZ.match(s)):
            z = _zone_source(m.group(1), ou) if est_source else _nom(m.group(1))
            if est_source:
                if noms_derogation is not None:
                    raise ErreurListes(f"{ou} : zone déclarée après une dérogation")
                zones_fichier.append(z)
            if not est_source:
                cfg.zones_contexte.add(z)
            if z not in cfg.zones:
                cfg.zones[z] = sys.intern(m.group(2))
                if est_source:
                    cfg.zones_sources.add(z)
        elif (m := _ACV.match(s)):
            b = _bloc_lu(m.group(1), ou)
            deja = cfg.acv.get(b)
            if deja and (deja[1] in sources) != est_source:
                # Même bloc dans une source ET dans le contexte (IP de l'allowlist d'adblock qui est aussi une TV) :
                # seule la vue du contexte reste dans le nouvel ensemble, c'est elle qui compte (et le conflit est dit).
                cfg.conflits_vue.add(b)
                if est_source:
                    continue
            cfg.acv[b] = (m.group(2), nom_fichier)
        elif (m := _AC.match(s)):
            b = _bloc_lu(m.group(1), ou)
            cfg.acl.setdefault(b, m.group(2))
            if m.group(2) == "allow" and b not in cfg.allow:
                cfg.allow.append(b)
        else:
            reconnue = False
        if est_source and not reconnue:                 # préfixe permis, forme inattendue : jamais ignorée en silence
            raise ErreurListes(f"{ou} : ligne non reconnue ({_directive(s)})")


def _ordre_noms(noms: Iterable[str]) -> List[str]:
    """Noms canoniques sans doublon, dans l'ordre où `secubox-derogation` les déplie (ordre des noms sans le point final :
    celui de l'ancien rendu d'adult-sync, `sorted(adult)`)."""
    return sorted(set(noms))


def compacte(texte: str) -> bool:
    """Vrai si une source porte au moins une directive de la forme compacte (#3893)."""
    return bool(_COMPACT.search(texte))


def developper(texte: str) -> str:
    """Le texte qu'Unbound charge pour une source (mode direct) : la forme compacte (#3893) dépliée en directives Unbound,
    une source sans directive compacte rendue TELLE QUELLE. À n'appeler que sur une source déjà acceptée par `lire`.
    `secubox-derogation` déplie une dérogation par nom (`local-zone-override`, ligne de l'ancien rendu), `secubox-ensemble`
    recopie ses zones dans la vue ; les lignes de déclaration (`secubox-derogation-zone`, section `secubox-ensemble`)
    disparaissent."""
    if not compacte(texte):
        return texte
    sortie = io.StringIO()
    section = None
    noms: Dict[str, str] = {}                        # nom canonique -> nom écrit (le premier), cible des dérogations
    ordre: Optional[List[str]] = None
    ensembles: Dict[str, List[str]] = {}
    ens = None
    deplies = 0
    for ligne in io.StringIO(texte):                 # découpage de `lire` (« \n » seul), jamais str.splitlines (relecture #3893)
        s = ligne.strip()
        if s and not ligne[:1].isspace() and re.fullmatch(r"[a-z-]+:", s):
            section, ens = s[:-1], None
            if section == "secubox-ensemble":
                continue
        elif section == "secubox-ensemble":
            m = _NAME.match(s)
            if m and ens is None:
                ens = ensembles[m.group(1)] = []
            elif (m := _LZ.match(s)) and ens is not None:
                ens.append(f"    {s}\n")
            continue
        elif section == "server" and (m := _DZ.match(s)):
            noms.setdefault(_nom(m.group(1)), m.group(1))
            continue
        elif section == "server" and (m := _DG.match(s)):
            bloc_, type_ = m.group(1), m.group(2)
            if ordre is None:
                ordre = _ordre_noms(noms)
            deplies += len(ordre)
            _plafond_deplie(deplies, sortie)
            for z in ordre:
                sortie.write(f'    local-zone-override: "{noms[z]}" {bloc_} {type_}\n')
            _plafond_deplie(deplies, sortie)
            continue
        elif section == "server" and (m := _LZ.match(s)):
            noms.setdefault(_nom(m.group(1)), m.group(1))
        elif section == "view" and (m := _ENS.match(s)):
            if m.group(1) not in ensembles:
                raise ErreurListes("ensemble inconnu (il se déclare avant la vue qui l'emploie)")
            deplies += len(ensembles[m.group(1)])
            _plafond_deplie(deplies, sortie)
            sortie.writelines(ensembles[m.group(1)])
            _plafond_deplie(deplies, sortie)
            continue
        sortie.write(ligne)
    return sortie.getvalue()


def _plafond_deplie(deplies: int, sortie: io.StringIO) -> None:
    if deplies > MAX_DEPLIES or sortie.tell() > MAX_SOURCE:
        raise ErreurListes("forme compacte trop grande une fois dépliée (rien n'est posé)")


# Ce que `lire` retient d'un fichier : un CONTEXTE qui ne change qu'ailleurs (local-data, interface:) ne change aucune décision.
_DECISIFS = ("local-zone:", "local-zone-override:", "access-control:", "access-control-view:", "name:", "view-first:")


def empreinte(fichiers: Iterable[Path]) -> str:
    """Empreinte de ce que le compilateur lit des fichiers de CONTEXTE (sections, vues, zones, dérogations, access-control),
    fichier par fichier dans l'ordre de lecture : 60-secubox-noms change plusieurs fois par jour (local-data) sans qu'il
    faille relancer deux minutes de compilation, mais une vue TV ou un réseau nouveau impose de recompiler (ses adresses ne
    porteraient aucune étiquette)."""
    return _empreintes(fichiers, separer=False)[0]


def empreintes(fichiers: Iterable[Path]) -> Tuple[str, str]:
    """(structure, zones des vues) du CONTEXTE (#4040). Les zones `local-zone` bloquantes ou traversantes DANS UNE VUE du
    contexte (règles apprises des TV, tri Netflix, garde) vont à part : Unbound évalue la vue AVANT le 92 pour les seuls
    clients de la vue, donc une telle zone ajoutée agit d'elle-même (le 92 n'est pas consulté pour ce nom) ; retirée, le 92
    périmé ne peut que bloquer TROP (le profil de la vue y était compté bloqué), jamais trop peu. Le 92 n'a donc pas à être
    recompilé sur-le-champ pour elles : ad-guard les pose à chaud, la compilation complète les rattrape plus tard, espacée.
    Tout le reste (vues, view-first, access-control, dérogations, zones d'un autre type) reste dans la structure."""
    return _empreintes(fichiers, separer=True)


def _empreintes(fichiers: Iterable[Path], separer: bool) -> Tuple[str, str]:
    h, hv = hashlib.sha256(), hashlib.sha256()
    for f in sorted(fichiers, key=lambda p: Path(p).name):
        f = Path(f)
        fichier_vu, section, section_vue, vue = False, "", False, ""
        with f.open(encoding="utf-8", errors="replace") as fh:
            for ligne in fh:
                s = ligne.strip()
                if not ligne[:1].isspace() and re.fullmatch(r"[a-z-]+:", s):
                    section, section_vue, vue = s, False, ""
                    continue
                if not s.startswith(_DECISIFS):
                    continue
                if section == "view:" and s.startswith("name:"):
                    vue = " ".join(s.split())
                if separer and section == "view:":
                    mm = _LZ.match(" ".join(s.split()))
                    if mm and (mm.group(2) in BLOQUANTS or mm.group(2) in TRAVERSANTS) and mm.group(1) != ".":
                        hv.update(f.name.encode() + b"\0" + vue.encode() + b"\0" + " ".join(s.split()).encode() + b"\n")
                        continue
                if not fichier_vu:                     # un fichier sans ligne décisive (que des local-data) ne compte pas
                    h.update(b"\0F" + f.name.encode())
                    fichier_vu = True
                if not section_vue:
                    h.update(b"\0S" + section.encode())
                    section_vue = True
                h.update(b"\n" + " ".join(s.split()).encode())
    return h.hexdigest(), hv.hexdigest()


def _contient(petit: ipaddress._BaseNetwork, grand: ipaddress._BaseNetwork) -> bool:
    return petit.version == grand.version and petit.subnet_of(grand)


def _plus_specifique(net, candidats: Iterable[str]) -> Optional[str]:
    best = None
    for b in candidats:
        n = ipaddress.ip_network(b)
        if _contient(net, n) and (best is None or n.prefixlen > best[1].prefixlen):
            best = (b, n)
    return best[0] if best else None


class _Modele:
    """Décisions ACTUELLES d'Unbound pour une configuration, par classe de clients."""

    def __init__(self, cfg: Config, vues_gardees: set):
        self.cfg, self.vues_gardees = cfg, vues_gardees
        self.ov_par_bloc = cfg.ov_par_bloc
        self.noeuds = {*cfg.acl, *cfg.acv, *DEFAUTS_UNBOUND}            # éléments d'ACL de l'ANCIENNE configuration
        self.ov_zones = set().union(*cfg.ov_par_bloc.values())          # zones dérogées pour au moins un bloc (`masque`)

    def noeud(self, net) -> Optional[str]:
        """L'élément d'ACL d'un client : le PLUS PRÉCIS de tous (access-control, vue). Unbound ne fait rien hériter d'un
        bloc plus large : ni sa vue, ni ses étiquettes (relecture #3205)."""
        return _plus_specifique(net, self.noeuds)

    def action(self, noeud: Optional[str]) -> Optional[str]:
        """Action d'accès de l'élément ; un élément créé par une vue (ou un défaut d'Unbound) est « allow » ; None : refusé."""
        if noeud is None:
            return None
        return self.cfg.acl.get(noeud, "allow")

    def profil(self, net) -> Tuple[Optional[str], Tuple[str, ...]]:
        """(vue, blocs de dérogation qui contiennent ce client, du plus spécifique au plus large)."""
        vb = self.noeud(net)
        vue = self.cfg.acv[vb][0] if vb in self.cfg.acv else None
        blocs = [b for b in self.ov_par_bloc if _contient(net, ipaddress.ip_network(b))]
        blocs.sort(key=lambda b: -ipaddress.ip_network(b).prefixlen)
        return vue, tuple(blocs)

    def _zone_globale(self, q: str) -> Optional[str]:
        if q in self.cfg.zones:
            return q
        for p in _parents(q):
            if p in self.cfg.zones:
                return p
        return None

    def decision(self, q: str, profil, global_seul: bool = False) -> bool:
        vue, blocs = profil
        if vue and not global_seul and vue in self.cfg.vues:
            v = self.cfg.vues[vue]
            zv = q if q in v["zones"] else next((p for p in _parents(q) if p in v["zones"]), None)
            if zv is not None and not (v["first"] and v["zones"][zv] in TRAVERSANTS):
                return v["zones"][zv] in BLOQUANTS
            if zv is None and not v["first"]:
                return False
        z = self._zone_globale(q)
        if z is None:
            return False
        for b in blocs:
            t = self.ov_par_bloc[b].get(z)
            if t is not None:
                return t in BLOQUANTS
        return self.cfg.zones[z] in BLOQUANTS


    def masque(self, q: str, profils: Iterable[Tuple[tuple, int]]) -> int:
        """Union des masques des profils qui voient `q` bloqué : `decision` pour chaque profil, mais la chaîne des parents,
        la zone globale et la zone de chaque vue calculées UNE fois par nom (#3893 : 12 profils sur gk2, deux tiers de la
        compilation passaient à refaire ces recherches). Mêmes décisions, vérifié par le 92 identique octet pour octet."""
        if q == ".":
            chaine = ["."]
        else:
            e = q.split(".")
            chaine = [".".join(e[i:]) for i in range(len(e))]
            chaine.append(".")
        zones, vues, ovb, ov_zones = self.cfg.zones, self.cfg.vues, self.ov_par_bloc, self.ov_zones
        zg = next((p for p in chaine if p in zones), None)
        zv_vue: Dict[str, Optional[str]] = {}
        s = 0
        for (vue, blocs, garde), msk in profils:
            if vue and not garde and vue in vues:
                v = vues[vue]
                vz = v["zones"]
                if vue in zv_vue:
                    zv = zv_vue[vue]
                else:
                    zv = zv_vue[vue] = next((p for p in chaine if p in vz), None)
                if zv is not None and not (v["first"] and vz[zv] in TRAVERSANTS):
                    if vz[zv] in BLOQUANTS:
                        s |= msk
                    continue
                if zv is None and not v["first"]:
                    continue
            if zg is None:
                continue
            if zg not in ov_zones:
                if zones[zg] in BLOQUANTS:
                    s |= msk
                continue
            for b in blocs:
                t = ovb[b].get(zg)
                if t is not None:
                    bloque = t in BLOQUANTS
                    break
            else:
                bloque = zones[zg] in BLOQUANTS
            if bloque:
                s |= msk
        return s


def decision_ancienne(cfg: Config, q: str, ip: str) -> bool:
    """Décision d'Unbound sur la configuration `cfg` telle quelle, pour un client (tests, banc)."""
    return _Modele(cfg, set()).decision(_nom(q), _Modele(cfg, set()).profil(ipaddress.ip_network(ip)))


def compiler(sources: Iterable[Path], contexte: Iterable[Path]) -> Tuple[str, dict]:
    """(texte de 92-secubox-listes.conf, statistiques). `sources` : les fichiers des générateurs ; `contexte` : les AUTRES
    fichiers de unbound.conf.d (lus pour le calcul, jamais réécrits). Lève ErreurListes sur une source illisible."""
    debut = time.monotonic()
    sources, contexte = [Path(p) for p in sources], [Path(p) for p in contexte]
    noms_sources = {p.name for p in sources}
    cfg = lire(sources + [p for p in contexte if p.name not in noms_sources], sources=noms_sources)
    vues_gardees = {v for v, d in cfg.vues.items() if d["fichier"] not in noms_sources}
    m = _Modele(cfg, vues_gardees)

    classes = sorted({*cfg.acl, *cfg.acv, *cfg.ov_par_bloc, *DEFAUTS_UNBOUND},
                     key=lambda b: (ipaddress.ip_network(b).version, ipaddress.ip_network(b).prefixlen, b))
    idx = {c: i for i, c in enumerate(classes)}
    toutes = (1 << len(classes)) - 1
    # Les classes de même profil (même vue, mêmes dérogations, même portée de vue) décident pareil : un calcul par profil.
    profils: Dict[tuple, int] = defaultdict(int)
    for c in classes:
        vue, blocs = m.profil(ipaddress.ip_network(c))
        profils[(vue, blocs, vue in vues_gardees)] |= 1 << idx[c]

    avant = (len(cfg.zones_sources) + sum(len(d["zones"]) for v, d in cfg.vues.items() if v not in vues_gardees)
             + sum(1 for b, zs in cfg.ov_par_bloc.items() for z in zs if z not in cfg.ov_contexte))
    # Seules les zones GLOBALES du contexte restent à leur fichier. Une zone d'une vue gardée (TV d'ad-guard) n'est pas une
    # zone globale : la retirer des candidats laissait doubleclick.net, adnxs.com… sans blocage pour tout appareil hors TV
    # (constaté sur gk2 le 2026-10-27). La vue, évaluée d'abord par Unbound, garde la main pour ses propres clients.
    # #4591 : un nom qu'un fichier de contexte déclare lui-même en zone GLOBALE (piège DNS de dns-guard, `redirect`) n'est
    # jamais réémis dans le 92, même si une liste le bloque aussi : deux `local-zone` du même nom ne font qu'une zone chez
    # Unbound (la première lue gagne, avec un avertissement « duplicate local-zone ») ; le fichier de contexte garde la main.
    exclus = (set(cfg.zones) - cfg.zones_sources) | cfg.zones_contexte | {"."}
    references = cfg.ov_contexte

    def candidats():
        vus = set()
        for z in cfg.zones_sources:
            if z not in exclus:
                vus.add(z)
                yield z
        for v, d in cfg.vues.items():
            if v not in vues_gardees:
                for z in d["zones"]:
                    if z not in exclus and z not in vus:
                        vus.add(z)
                        yield z

    # S : classes qui voient chaque domaine bloqué ; X (rare) : classes à rendre transparentes sous un parent bloqué.
    S: Dict[str, int] = {}
    liste_profils = list(profils.items())
    for d in candidats():
        S[d] = m.masque(d, liste_profils)
    X: Dict[str, int] = {}
    for d, sd in S.items():
        nonb = toutes & ~sd
        if nonb:
            x = 0
            for a in _parents(d):
                sa = S.get(a)
                if sa:
                    x |= nonb & sa
            if x:
                X[d] = x

    elagues = set()
    for d, sd in S.items():
        if not sd or d in X or d in references:
            continue
        reste = sd
        for a in _parents(d):
            if not reste:
                break
            if a in S:
                touche = reste & (S[a] | X.get(a, 0))
                if touche & ~S[a]:
                    reste = -1                                 # le plus proche parent applicable répondrait autrement
                    break
                reste &= ~touche
        if reste == 0:
            elagues.add(d)

    # Une dérogation du contexte (autorisation TV, #3548) sur un nom qu'AUCUNE liste ne bloque : Unbound refuse un
    # local-zone-override sans zone (« no local-zone for local-zone-override », toute la configuration tombe, constaté
    # sur gk2 avec api.oqee.net). Une zone transparente le rend valide sans rien changer : le nom n'était bloqué nulle part.
    orphelines = sorted(z for z in references if z not in cfg.zones and z != "." and _NOM_ZONE.fullmatch(z))
    nb_candidats, nb_elagues, nb_exceptions = len(S), len(elagues), len(X)
    emis = sorted(d for d, sd in S.items() if d not in elagues and (sd or d in X or d in references))
    del elagues
    groupes: Dict[Tuple[int, int], str] = {}
    etiquette: Dict[str, str] = {}
    for d in emis:
        cle = (S[d], X.get(d, 0))
        if cle == (toutes, 0):
            continue
        if cle not in groupes:
            groupes[cle] = f"sbx{len(groupes)}"
        etiquette[d] = groupes[cle]

    # Éléments d'ACL du 92. Une classe qui existe déjà dans la nouvelle configuration (access-control du contexte, vue du
    # contexte, défaut d'Unbound) n'est pas redéclarée. Une classe NOUVELLE (vue d'une source compilée, cible d'une
    # dérogation) reprend l'ACTION et la VUE GARDÉE de l'élément qui la couvrait : rien n'est ouvert qui ne l'était pas, et
    # un exempté sous une vue TV garde sa vue. Sans élément couvrant, la classe était refusée : aucun élément n'est créé.
    acl_rendu: Dict[str, Tuple[Optional[str], Optional[str]]] = {}            # classe -> (action à déclarer, vue à déclarer)
    sans_element = set()
    for c in classes:
        n = m.noeud(ipaddress.ip_network(c))
        action = m.action(n)
        if action is None or action in _ACTIONS_FERMEES:
            sans_element.add(c)                       # refusé avant, refusé après : ni élément nouveau, ni étiquettes
            continue
        if c in cfg.acl or c in DEFAUTS_UNBOUND or (c in cfg.acv and cfg.acv[c][1] not in noms_sources):
            continue                                  # existe déjà dans la nouvelle configuration
        vue = cfg.acv[n][0] if n in cfg.acv and cfg.acv[n][0] in vues_gardees else None
        acl_rendu[c] = (action, vue)
    # RETOUCHE (#3548) : ce qu'il faut pour reposer les seules lignes d'adresses quand une TV change d'adresse. Les
    # étiquettes d'une classe ne dépendent que de son profil (vue, CONTENU des dérogations, portée) : on les note par profil.
    ov_h = {b: _hash_ov(zs) for b, zs in cfg.ov_par_bloc.items()}
    ov_ctx = _blocs_ov_contexte(contexte, noms_sources)
    meta_profils: Dict[str, dict] = {}
    for c in classes:
        if c in sans_element:
            continue
        i = idx[c]
        meta_profils.setdefault(_cle_profil(m, c, ov_h, vues_gardees), {
            "tags": [t for (s_, x_), t in groupes.items() if ((s_ | x_) >> i) & 1],
            "x": [t for (s_, x_), t in groupes.items() if (x_ >> i) & 1]})
    meta = {"version": 1, "tags": list(groupes.values()), "profils": meta_profils,
            "src_acv": {b: v for b, (v, f) in cfg.acv.items() if f in noms_sources},
            "src_ov": {b: h for b, h in ov_h.items() if b not in ov_ctx},
            "squelette": squelette([p for p in contexte if p.name not in noms_sources])}
    for grand in (cfg.zones, cfg.vues, cfg.ov_par_bloc, cfg.zones_sources):   # libéré avant le rendu (pic mesuré sur gk2)
        grand.clear()
    sortie = io.StringIO()                       # pas de liste d'1,5 million de lignes : un seul tampon
    sortie.write("# SPDX-License-Identifier: LicenseRef-CMSD-1.0\n"
                 "# GÉNÉRÉ par secubox-dns-listes — ne pas éditer : les sources sont dans /var/lib/secubox-dns-listes/sources (#3205).\n"
                 "server:\n")
    if groupes:
        sortie.write('    define-tag: "' + " ".join(groupes.values()) + '"\n')
    for c, (action, vue) in acl_rendu.items():
        sortie.write(f"    access-control: {c} {action}\n")
        if vue:
            sortie.write(f"    access-control-view: {c} {vue}\n")
    for c in classes:
        if c in sans_element:
            continue
        i = idx[c]
        tags = [t for (s, x), t in groupes.items() if ((s | x) >> i) & 1]
        if tags:
            sortie.write(f'    access-control-tag: {c} "' + " ".join(tags) + '"\n')
        for (s, x), t in groupes.items():
            if (x >> i) & 1:
                sortie.write(f"    access-control-tag-action: {c} {t} always_transparent\n")
    for d in emis:
        if not _NOM_ZONE.fullmatch(d):
            raise ErreurListes(f"nom de zone inattendu ({len(d)} caractères, caractère hors de [a-z0-9_.-])")
        sortie.write(f'    local-zone: "{d}." always_nxdomain\n')
        if d in etiquette:
            sortie.write(f'    local-zone-tag: "{d}." "{etiquette[d]}"\n')
    for d in orphelines:
        sortie.write(f'    local-zone: "{d}." transparent\n')
    stats = {"sources": sorted(noms_sources), "classes": len(classes), "orphelines": len(orphelines), "profils": len(profils),
             "zones_chargees_avant": avant, "candidats": nb_candidats, "elagues": nb_elagues, "emis": len(emis),
             "etiquettes": len(groupes), "exceptions": nb_exceptions, "conflits_vue": len(cfg.conflits_vue),
             "duree_s": round(time.monotonic() - debut, 1), "retouche": meta}
    return sortie.getvalue(), stats


# ── retouche : une TV change d'adresse, on ne recompile pas (#3548) ──────────────────────────────────────────────────

_ADRESSES = ("access-control-view:", "local-zone-override:")


def _hash_ov(zones: Dict[str, str]) -> str:
    return hashlib.sha256("\n".join(f"{z} {t}" for z, t in sorted(zones.items())).encode()).hexdigest()[:16]


def _cle_profil(m: "_Modele", c: str, ov_h: Dict[str, str], vues_gardees: set) -> str:
    """Profil d'une classe SANS ses adresses : sa vue, le contenu (empreinte) des dérogations qui la couvrent, la portée."""
    vue, blocs = m.profil(ipaddress.ip_network(c))
    return json.dumps([vue, [ov_h.get(b, "?") for b in blocs], vue in vues_gardees])


def _blocs_ov_contexte(fichiers: Iterable[Path], sources: set) -> set:
    out = set()
    for f in fichiers:
        if Path(f).name in sources:
            continue
        with Path(f).open(encoding="utf-8", errors="replace") as fh:
            for ligne in fh:
                mm = _OV.match(ligne.strip())
                if mm:
                    with contextlib.suppress(ValueError):
                        out.add(bloc(mm.group(2)))
    return out


def squelette(fichiers: Iterable[Path]) -> str:
    """Empreinte du contexte SANS les adresses des vues et des dérogations : égale tant que seules des adresses de TV
    changent (mêmes vues, mêmes zones, mêmes access-control)."""
    h = hashlib.sha256()
    for f in sorted(fichiers, key=lambda p: Path(p).name):
        f = Path(f)
        ordre, ensemble, section = [], set(), ""
        with f.open(encoding="utf-8", errors="replace") as fh:
            for ligne in fh:
                st = ligne.strip()
                if not ligne[:1].isspace() and re.fullmatch(r"[a-z-]+:", st):
                    section = st
                    continue
                if not st.startswith(_DECISIFS):
                    continue
                if (mm := _ACV.match(st)) and section == "server:":
                    ensemble.add("acv " + mm.group(2))
                elif (mm := _OV.match(st)) and section == "server:":
                    ensemble.add(f"ov {_nom(mm.group(1))} {mm.group(3)}")
                else:
                    ordre.append(section + " " + " ".join(st.split()))
        if ordre or ensemble:
            h.update(b"\0F" + f.name.encode() + b"\0" + "\n".join(ordre).encode() + b"\0" + "\n".join(sorted(ensemble)).encode())
    return h.hexdigest()


def retoucher(ancien: str, meta: dict, contexte: Iterable[Path]) -> Optional[Tuple[str, dict]]:
    """Le 92 avec les seules lignes d'adresses reposées, ou None s'il faut recompiler (contexte autre que des adresses,
    profil inconnu, méta absente). Les zones (l'essentiel du fichier) sont reprises octet pour octet."""
    debut = time.monotonic()
    contexte = [Path(p) for p in contexte]
    if not isinstance(meta, dict) or meta.get("version") != 1 or squelette(contexte) != meta.get("squelette"):
        return None
    coupe = ancien.find('\n    local-zone: "')
    if coupe < 0 or not ancien.startswith("# SPDX"):
        return None
    cfg = lire(contexte, sources=())
    vues_gardees = set(cfg.vues)
    for b, v in (meta.get("src_acv") or {}).items():
        cfg.acv.setdefault(b, (v, "source"))
    ov_h = {b: _hash_ov(zs) for b, zs in cfg.ov_par_bloc.items()}
    for b, h in (meta.get("src_ov") or {}).items():
        cfg.ov_par_bloc.setdefault(b, {})
        ov_h.setdefault(b, h)
    m = _Modele(cfg, vues_gardees)
    classes = sorted({*cfg.acl, *cfg.acv, *cfg.ov_par_bloc, *DEFAUTS_UNBOUND},
                     key=lambda b: (ipaddress.ip_network(b).version, ipaddress.ip_network(b).prefixlen, b))
    profils = meta.get("profils") or {}
    sortie = io.StringIO()
    sortie.write("# SPDX-License-Identifier: LicenseRef-CMSD-1.0\n"
                 "# GÉNÉRÉ par secubox-dns-listes — ne pas éditer : les sources sont dans /var/lib/secubox-dns-listes/sources (#3205).\n"
                 "server:\n")
    if meta.get("tags"):
        sortie.write('    define-tag: "' + " ".join(meta["tags"]) + '"\n')
    lignes_tags = []
    for c in classes:
        n = m.noeud(ipaddress.ip_network(c))
        action = m.action(n)
        if action is None or action in _ACTIONS_FERMEES:
            continue
        p = profils.get(_cle_profil(m, c, ov_h, vues_gardees))
        if p is None:
            return None                                # profil jamais compilé : ses étiquettes sont inconnues
        if not (c in cfg.acl or c in DEFAUTS_UNBOUND or (c in cfg.acv and cfg.acv[c][1] != "source")):
            vue = cfg.acv[n][0] if n in cfg.acv and cfg.acv[n][0] in vues_gardees else None
            sortie.write(f"    access-control: {c} {action}\n")
            if vue:
                sortie.write(f"    access-control-view: {c} {vue}\n")
        if p["tags"]:
            lignes_tags.append(f'    access-control-tag: {c} "' + " ".join(p["tags"]) + '"\n')
        for t in p["x"]:
            lignes_tags.append(f"    access-control-tag-action: {c} {t} always_transparent\n")
    sortie.writelines(lignes_tags)
    sortie.write(ancien[coupe + 1:])
    return sortie.getvalue(), {"retouche": True, "classes": len(classes), "duree_s": round(time.monotonic() - debut, 1)}
