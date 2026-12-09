# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""SecuBox Sensor (#4604) : lecture du distributeur nDPIsrvd et agrégation BORNÉE des flux.

Trame nDPIsrvd (même lecture que sbxdpi) : 5 chiffres de longueur, puis le corps JSON. Les événements de PAQUET (qui
portent le paquet en base64) sont écartés AVANT toute analyse JSON : aucun contenu n'est lu ni gardé. D'un événement de
flux, seuls sont retenus : identifiant, application et catégorie nDPI, adresses et octets (charge utile L4 cumulée).

Bornes : FLUX_MAX flux actifs (le plus ancien est clos d'office), APPS_MAX applications et LOCAUX_MAX adresses locales en
cumul (le surplus est replié dans « Autres »), HISTO points par mini-série.
"""
from __future__ import annotations

import ipaddress
import json
import socket
import threading
import time
from collections import OrderedDict, deque
from typing import Any, Dict, Optional

DISTRIBUTEUR = "/run/secubox/ndpi/distributor.sock"
CHIFFRES = 5
TRAME_MAX = 33792
FLUX_MAX = 4096
APPS_MAX = 256
LOCAUX_MAX = 512
HISTO = 40
AUTRES = "Autres"
FIN = ("end", "idle")


#: Réseaux « locaux » (appareils derrière la sonde) : RFC 1918, lien local, ULA. Pas `is_private`, qui compte aussi les
#: plages de documentation et réservées (192.0.2.0/24, 203.0.113.0/24…) comme locales.
RESEAUX_LOCAUX = tuple(ipaddress.ip_network(r) for r in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fc00::/7", "fe80::/10"))


def ip_locale(a: str) -> bool:
    try:
        ip = ipaddress.ip_address(a)
    except ValueError:
        return False
    return any(ip.version == r.version and ip in r for r in RESEAUX_LOCAUX)


class Agregat:
    def __init__(self, flux_max: int = FLUX_MAX, apps_max: int = APPS_MAX, locaux_max: int = LOCAUX_MAX,
                 histo: int = HISTO, horloge=time.time) -> None:
        self.flux_max, self.apps_max, self.locaux_max, self.histo = flux_max, apps_max, locaux_max, histo
        self.horloge = horloge
        self.verrou = threading.Lock()
        self.flux: "OrderedDict[int, Dict[str, Any]]" = OrderedDict()
        self.apps: Dict[str, Dict[str, Any]] = {}        # cumul des flux clos
        self.locaux: Dict[str, Dict[str, Any]] = {}
        self.series: Dict[str, deque] = {}
        self.totaux_precedents: Dict[str, int] = {}
        self.connecte = False
        self.depuis: Optional[float] = None
        self.evenements = 0
        self.ecartes = 0
        self.clos_d_office = 0

    # --- ingestion ---
    def ingerer(self, ev: Dict[str, Any]) -> None:
        nom = ev.get("flow_event_name")
        fid = ev.get("flow_id")
        if not isinstance(nom, str) or not isinstance(fid, int):
            self.ecartes += 1
            return
        ndpi = ev.get("ndpi") if isinstance(ev.get("ndpi"), dict) else {}
        src, dst = str(ev.get("src_ip") or ""), str(ev.get("dst_ip") or "")
        with self.verrou:
            self.evenements += 1
            f = self.flux.get(fid)
            if f is None:
                if nom in FIN:
                    return
                local = src if ip_locale(src) else (dst if ip_locale(dst) else None)
                f = {"app": "Inconnu", "cat": "Non classé", "local": local, "octets": 0, "debut": self.horloge()}
                self.flux[fid] = f
                while len(self.flux) > self.flux_max:
                    _, vieux = self.flux.popitem(last=False)
                    self.clos_d_office += 1
                    self._clore(vieux)
            else:
                self.flux.move_to_end(fid)
            proto = ndpi.get("proto")
            if isinstance(proto, str) and proto:
                f["app"] = proto[:64]
            cat = ndpi.get("category")
            if isinstance(cat, str) and cat:
                f["cat"] = cat[:48]
            octets = 0
            for k in ("flow_src_tot_l4_payload_len", "flow_dst_tot_l4_payload_len"):
                v = ev.get(k)
                if isinstance(v, int) and v > 0:
                    octets += v
            if octets >= f["octets"]:
                f["octets"] = octets
            if nom in FIN:
                del self.flux[fid]
                self._clore(f)

    def _clore(self, f: Dict[str, Any]) -> None:
        a = self._case(self.apps, f["app"], self.apps_max, {"cat": f["cat"]})
        a["octets"] += f["octets"]
        a["flux"] += 1
        if f["local"]:
            loc = self._case(self.locaux, f["local"], self.locaux_max, {})
            loc["octets"] += f["octets"]
            loc["flux"] += 1

    @staticmethod
    def _case(table: Dict[str, Dict[str, Any]], cle: str, borne: int, extra: Dict[str, Any]) -> Dict[str, Any]:
        c = table.get(cle)
        if c is None:
            if len(table) >= borne:
                # repli du plus petit dans « Autres » (la clé « Autres » elle-même n'est jamais repliée)
                petit = min((k for k in table if k != AUTRES), key=lambda k: table[k]["octets"], default=None)
                if petit is not None:
                    p = table.pop(petit)
                    o = table.setdefault(AUTRES, {"octets": 0, "flux": 0, **({"cat": "—"} if "cat" in p else {})})
                    o["octets"] += p["octets"]
                    o["flux"] += p["flux"]
                if len(table) >= borne:
                    cle = AUTRES
                    c = table.get(cle)
            if c is None:
                c = table[cle] = {"octets": 0, "flux": 0, **extra}
        return c

    # --- lecture ---
    def _totaux_apps(self) -> Dict[str, Dict[str, Any]]:
        res = {k: {"octets": v["octets"], "flux_clos": v["flux"], "actifs": 0, "cat": v.get("cat", "—")}
               for k, v in self.apps.items()}
        for f in self.flux.values():
            r = res.setdefault(f["app"], {"octets": 0, "flux_clos": 0, "actifs": 0, "cat": f["cat"]})
            r["octets"] += f["octets"]
            r["actifs"] += 1
        return res

    def tic(self) -> None:
        """Appelé à pas fixe par l'échantillonneur : octets gagnés par application depuis le tic précédent."""
        with self.verrou:
            tot = self._totaux_apps()
            for app, r in tot.items():
                avant = self.totaux_precedents.get(app)
                s = self.series.get(app)
                if s is None:
                    if len(self.series) >= self.apps_max:
                        continue
                    s = self.series[app] = deque(maxlen=self.histo)
                s.append(max(0, r["octets"] - avant) if avant is not None else 0)
            for app in list(self.series):
                if app not in tot:
                    del self.series[app]
            self.totaux_precedents = {k: v["octets"] for k, v in tot.items()}

    def apercu(self, n: int = 12) -> Dict[str, Any]:
        with self.verrou:
            tot = self._totaux_apps()
            apps = sorted(tot.items(), key=lambda kv: kv[1]["octets"], reverse=True)[:n]
            cats: Dict[str, Dict[str, int]] = {}
            for app, r in tot.items():
                c = cats.setdefault(r["cat"], {"octets": 0, "actifs": 0})
                c["octets"] += r["octets"]
                c["actifs"] += r["actifs"]
            locaux = {k: {"octets": v["octets"], "flux_clos": v["flux"], "actifs": 0, "apps": {}} for k, v in self.locaux.items()}
            for f in self.flux.values():
                if not f["local"]:
                    continue
                r = locaux.setdefault(f["local"], {"octets": 0, "flux_clos": 0, "actifs": 0, "apps": {}})
                r["octets"] += f["octets"]
                r["actifs"] += 1
                if len(r["apps"]) < 16 or f["app"] in r["apps"]:
                    r["apps"][f["app"]] = r["apps"].get(f["app"], 0) + f["octets"]
            top_locaux = sorted(locaux.items(), key=lambda kv: kv[1]["octets"], reverse=True)[:n]
            return {
                "distributeur": {"connecte": self.connecte, "depuis": self.depuis, "evenements": self.evenements,
                                 "ecartes": self.ecartes, "clos_d_office": self.clos_d_office},
                "actifs": len(self.flux),
                "bornes": {"flux": self.flux_max, "applications": self.apps_max, "locaux": self.locaux_max},
                "applications": [{"nom": k, "categorie": v["cat"], "octets": v["octets"], "actifs": v["actifs"],
                                  "flux_clos": v["flux_clos"], "serie": list(self.series.get(k) or [])} for k, v in apps],
                "categories": [{"nom": k, **v} for k, v in sorted(cats.items(), key=lambda kv: kv[1]["octets"], reverse=True)[:n]],
                "locaux": [{"ip": k, "octets": v["octets"], "actifs": v["actifs"], "flux_clos": v["flux_clos"],
                            "apps": [a for a, _ in sorted(v["apps"].items(), key=lambda kv: kv[1], reverse=True)[:4]]}
                           for k, v in top_locaux],
            }

    def par_ip(self) -> Dict[str, Dict[str, Any]]:
        """Octets et flux actifs par adresse locale (toutes, bornées par LOCAUX_MAX + flux actifs)."""
        return {x["ip"]: x for x in self.apercu(n=self.locaux_max + self.flux_max)["locaux"]}


def lire_trames(flot, agregat: Agregat) -> None:
    """Lit les trames d'un flot binaire jusqu'à sa fin ; ValueError si la trame est désynchronisée."""
    while True:
        tete = flot.read(CHIFFRES)
        if not tete or len(tete) < CHIFFRES:
            return
        try:
            n = int(tete.strip())
        except ValueError:
            raise ValueError("longueur de trame illisible") from None
        if n <= 0 or n > TRAME_MAX:
            raise ValueError("longueur de trame hors bornes")
        corps = flot.read(n)
        if len(corps) < n:
            return
        # paquet (contenu en base64) ou autre que flux : écarté sans être analysé
        if b'"flow_event_name"' not in corps or b'"packet_event_name"' in corps:
            agregat.ecartes += 1
            continue
        try:
            ev = json.loads(corps)
        except ValueError:
            agregat.ecartes += 1
            continue
        if isinstance(ev, dict):
            ev.pop("pkt", None)
            agregat.ingerer(ev)


class Lecteur(threading.Thread):
    """Fil de lecture du distributeur ; se reconnecte avec un délai ; jamais d'exception hors du fil."""

    def __init__(self, agregat: Agregat, chemin: str = DISTRIBUTEUR, delai: float = 5.0) -> None:
        super().__init__(name="sensor-ndpi", daemon=True)
        self.agregat, self.chemin, self.delai = agregat, chemin, delai
        self.arret = threading.Event()

    def run(self) -> None:
        while not self.arret.is_set():
            try:
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                    s.settimeout(10)
                    s.connect(self.chemin)
                    s.settimeout(120)
                    self.agregat.connecte = True
                    self.agregat.depuis = time.time()
                    with s.makefile("rb", buffering=65536) as flot:
                        lire_trames(flot, self.agregat)
            except (OSError, ValueError):
                pass
            self.agregat.connecte = False
            self.arret.wait(self.delai)
