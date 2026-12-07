# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""
SecuBox-Deb :: secubox-nac — background collector + double-cache (#817 Task 4).

Replaces the per-request inline `_discover_clients()` calls (the #808
aggregator SPOF: a shared single-process loop blocked by subprocess-heavy
discovery on every request) with one passive background loop:
`discover()` -> enrich -> `store.upsert()`, publishing an in-memory
`snapshot()` list that FastAPI handlers read as plain `def` (threadpooled,
short, non-blocking). `discover` is imported as a module-level name (not
called via a class attribute) so tests can `monkeypatch.setattr(api.
collector, "discover", ...)` without touching `discovery.py`.

Pure stdlib + local package imports only — no FastAPI import here.
"""
from __future__ import annotations

import asyncio
import contextlib
import logging
import time

from .discovery import discover
from .enrich import classify_device_type, openwrt_fingerprint, oui_vendor, risk_score
from .osdetect import DeviceEvidence, detecter, mac_aleatoire
from .presence.alerts import evaluate, load_config
from .presence.geo import enrich_origin
from .presence.kbin import collect_kbin
from .presence.local import collect_local
from .presence.mailer import send_alert
from .presence.store import PresenceStore
from .presence.wan import collect_wan
from .store import DeviceStore

logger = logging.getLogger("secubox.nac.collector")


# #4262 : last_seen persisté au plus toutes les 5 min par appareil inchangé ; WAL ramené à zéro toutes les 10 passes.
LAST_SEEN_PERIODE = 300
CHECKPOINT_TOUS_LES = 10


class Collector:
    """Background passive-discovery loop with an in-memory double-cache.

    `cycle_once()` is the synchronous unit of work (discover -> enrich ->
    upsert) so tests can drive exactly one cycle deterministically.
    `run_forever()` is the async wrapper that calls it every `interval`
    seconds until cancelled — this is the task started at FastAPI
    `startup`, replacing the old `_monitor_clients()`.

    Project B (#820 Task 5): when constructed with a `presence_store`,
    the SAME off-loop `cycle_once()` also runs the cross-plane presence
    collectors (`collect_local`/`collect_wan`/`collect_kbin`) — no second
    loop, no separate executor hop, so the off-loop guarantee `run_forever`
    already provides for device discovery covers presence collection too.
    """

    def __init__(
        self,
        store: DeviceStore,
        oui_map: dict,
        interval: int = 30,
        presence_store: PresenceStore | None = None,
        dns_provider=None,
        quarantaine_auto=None,
        admission=None,
    ):
        self.store = store
        self.oui_map = oui_map
        self.interval = interval
        self.presence_store = presence_store
        # #2236 : `dns_provider() -> {ip: [domaines]}` — les domaines de connectivité vus par le DNS, pour déduire l'OS. Facultatif, jamais bloquant.
        self.dns_provider = dns_provider
        # #2274 : quarantaine automatique d'un appareil du LAN sous mesure QUARANTINE d'actord ; un tour par cycle, jamais bloquant.
        self.quarantaine_auto = quarantaine_auto
        # #4537 : politique d'admission (zone d'un nouvel appareil, approbation, délai de quarantaine) ; jamais bloquante.
        self.admission = admission
        self._dns_cache: dict = {}
        self._dns_at = 0.0
        self._snapshot: list[dict] = []
        # Project B (#820) whole-branch fix C1: the SAME dict is reused
        # across every `cycle_once()` call for this process's lifetime, so
        # `alerts.evaluate()`'s per-`(tier,plane)` email dedup window and
        # its `seen_countries` novelty memory actually span cycles instead
        # of resetting (and re-emailing) on every tick.
        self._alert_state: dict = {}
        # #4262 : dernière écriture par appareil, {mac: (signature, last_seen écrit)} ; un appareil inchangé n'est réécrit
        # que pour rafraîchir last_seen, au plus toutes les LAST_SEEN_PERIODE secondes (la vue mémoire garde l'heure exacte).
        self._ecrit: dict = {}
        self._cycles = 0

    def _dns_domaines(self) -> dict:
        """Domaines DNS par adresse, relus au plus toutes les 10 minutes ; un fournisseur défaillant donne le dernier résultat connu (ou rien)."""
        if self.dns_provider is None:
            return {}
        now = time.time()
        if now - self._dns_at >= 600:
            self._dns_at = now
            try:
                self._dns_cache = self.dns_provider() or {}
            except Exception:  # noqa: BLE001 - le DNS manquant n'empêche pas la découverte
                logger.warning("collector: dns_provider failed", exc_info=True)
        return self._dns_cache

    def _detecter(self, mac: str, dev: dict, enriched: dict, vendor, dns: dict, ecrire: bool = True) -> None:
        """#2236 : OS et type fin par preuves passives (osdetect) ; chaque conclusion porte sa source.
        #4262 : `ecrire=False` calcule seulement ; l'écriture se fait par `_ecrire_detection` si quelque chose a changé."""
        ev = DeviceEvidence(hostname=dev.get("hostname") or None, vendor=vendor, mac=mac, dns_domains=dns.get(dev.get("ip") or "", []),
                            is_openwrt=bool(enriched.get("is_openwrt")), is_secubox=bool(enriched.get("is_secubox")),
                            mdns=list(dev.get("bonjour_types") or []))
        d = detecter(ev)
        enriched.update(os=d["os"], os_source=d["os_source"], device_subtype=d["device_subtype"], mac_random=int(mac_aleatoire(mac)))
        if ecrire:
            self._ecrire_detection(mac, dev, enriched)

    def _ecrire_detection(self, mac: str, dev: dict, enriched: dict) -> None:
        try:   # #2440 : services et nom annoncés par Bonjour (la preuve disparue remplace)
            self.store.set_services(mac, dev.get("services") or [], dev.get("bonjour_name"))
        except Exception:  # noqa: BLE001
            logger.warning("collector: set_services failed for %s", mac, exc_info=True)
        try:
            self.store.set_detection(mac, os=enriched["os"], os_source=enriched["os_source"], device_subtype=enriched["device_subtype"],
                                     mac_random=bool(enriched["mac_random"]))
        except Exception:  # noqa: BLE001
            logger.warning("collector: set_detection failed for %s", mac, exc_info=True)

    @staticmethod
    def _signature(enriched: dict, dev: dict) -> str:
        """#4262 : tout ce qu'une écriture porterait, sauf les horodatages."""
        import json
        sig = {k: v for k, v in enriched.items() if k not in ("first_seen", "last_seen")}
        sig["_services"] = dev.get("services") or []
        sig["_bonjour"] = dev.get("bonjour_name")
        return json.dumps(sig, sort_keys=True, default=str)

    def cycle_once(self) -> None:
        """#4262 : une passe = un commit par base, l'une APRÈS l'autre : appareils et présences ont chacun leur connexion
        sur le même fichier ; deux transactions d'écriture ouvertes ensemble se bloqueraient (busy) — d'où deux lots successifs.
        Puis checkpoint TRUNCATE périodique du WAL."""
        with self.store.lot():
            self._cycle()
        if self.presence_store is not None:
            lot = self.presence_store.lot() if hasattr(self.presence_store, "lot") else contextlib.nullcontext()
            with lot:
                self._presences()
        self._cycles += 1
        if self._cycles % CHECKPOINT_TOUS_LES == 0:
            for st in (self.store, self.presence_store):
                try:
                    if st is not None and hasattr(st, "checkpoint"):
                        st.checkpoint()
                except Exception:  # noqa: BLE001 - un checkpoint manqué n'arrête pas la collecte
                    logger.warning("collector: checkpoint failed", exc_info=True)

    def _cycle(self) -> None:
        """Run one discover -> enrich -> upsert cycle, synchronously.

        A MAC not already present in the store is treated as a new
        client: it is recorded in `device_history` and fired through
        `_emit("client_joined", dev)` (the webhook hook). The in-memory
        snapshot is replaced with this cycle's enriched device list —
        handlers reading `snapshot()` always see the latest completed
        cycle, never a partial one.
        """
        try:
            devices = discover()
        except Exception:  # noqa: BLE001 - the collector loop must never die
            logger.warning("collector: discover() failed", exc_info=True)
            devices = []

        now = int(time.time())
        snapshot: list[dict] = []
        dns = self._dns_domaines()

        for dev in devices:
            mac = dev.get("mac")
            if not mac:
                continue

            existing_row = self.store.get(mac)
            is_new = existing_row is None
            # #817 addendum (Task 10): a device is "known" (trusted) if it
            # already existed in the store, or was explicitly allow-listed
            # (allow_state lives on that same existing row, so the second
            # clause is belt-and-braces if that ever changes). A device
            # seen for the first time is unknown; for a router that turns
            # into risk_score()'s rogue-AP/high-risk signal.
            is_known = (existing_row is not None) or (
                bool(existing_row) and existing_row.get("allow_state") == "allow"
            )

            hostname = dev.get("hostname", "")
            vendor = oui_vendor(mac, self.oui_map)
            device_type = classify_device_type(hostname, vendor)
            fp = openwrt_fingerprint(hostname, mac)

            # #817 addendum (Part B): `classify_device_type`'s "router"
            # keyword list is much smaller than `ROUTER_VENDORS` (it misses
            # tp-link/asus/linksys/d-link/gl.inet/xiaomi/huawei — the most
            # common rogue-AP candidates), so a router-vendor MAC with a
            # generic hostname fingerprints `is_router=True` but classifies
            # as "unknown". Left as "unknown", the omit-unknown guard right
            # below would skip risk scoring entirely and the
            # known-router-vs-rogue-AP HIGH signal (`risk_score`) would
            # never fire. Reclassify it as "router" here so it does.
            if device_type == "unknown" and fp["is_router"]:
                device_type = "router"

            # #817 whole-branch fix (I4): OMIT fields the enricher couldn't
            # determine so a re-seen migrated device isn't clobbered by a
            # sentinel through `upsert`'s best-value merge. A None vendor,
            # an "unknown" device_type (and therefore its derived risk) are
            # left out entirely — `upsert` then keeps the stored value on
            # an existing row, and the SQL DEFAULT applies for a new one.
            enriched = {
                **dev,
                "is_router": int(fp["is_router"]),
                "is_openwrt": int(fp["is_openwrt"]),
                "first_seen": now,
                "last_seen": now,
            }
            # #817 addendum: `interface` (from the ARP pass) is a best-value
            # store column feeding the `lxc` zone auto-classification. An
            # empty value must be OMITTED, not upserted — COALESCE treats ''
            # as a real value and would clobber a device's previously-recorded
            # br-lxc interface on a later lease-only (interface-less) sighting.
            if not enriched.get("interface"):
                enriched.pop("interface", None)
            if vendor:
                enriched["oui_vendor"] = vendor
            if device_type != "unknown":
                score, level = risk_score(device_type, fp["is_router"], is_known)
                enriched["device_type"] = device_type
                enriched["risk_score"] = score
                enriched["risk_level"] = level
            # #4262 : on n'écrit que si quelque chose a changé, ou pour rafraîchir last_seen toutes les LAST_SEEN_PERIODE s.
            self._detecter(mac, dev, enriched, vendor, dns, ecrire=False)
            sig = self._signature(enriched, dev)
            precedent = self._ecrit.get(mac)
            ecrire = is_new or precedent is None or precedent[0] != sig or now - precedent[1] >= LAST_SEEN_PERIODE
            if ecrire:
                self.store.upsert(enriched)
                self._ecrire_detection(mac, dev, enriched)
                self._ecrit[mac] = (sig, now)

            if is_new:
                self.store.record_event(mac, "client_joined", hostname or "")
                self._emit("client_joined", enriched)
                if self.admission is not None:
                    try:
                        self.admission.nouveau(enriched)
                    except Exception:  # noqa: BLE001 - la politique ne sabote jamais la découverte
                        logger.warning("collector: admission.nouveau failed", exc_info=True)

            snapshot.append(enriched)

        self._snapshot = snapshot

        if self.admission is not None:
            try:
                self.admission.tick()
            except Exception:  # noqa: BLE001 - idem
                logger.warning("collector: admission.tick failed", exc_info=True)

        if self.quarantaine_auto is not None:
            try:
                self.quarantaine_auto.tick()
            except Exception:  # noqa: BLE001 - une panne de la quarantaine ne sabote ni la découverte ni les cycles suivants
                logger.warning("collector: quarantaine_auto failed", exc_info=True)

        # Project B (#820 Task 5): run the cross-plane presence collectors
        # in this SAME off-loop cycle — `cycle_once` is only ever invoked
        # inline (tests) or via `run_forever`'s `run_in_executor` (the
        # board path), so no new blocking surface is introduced on the
        # shared aggregator loop. Each plane is independently wrapped: a
        # single collector already fails safe internally (never raises),
        # but this belt-and-braces try/except guarantees a genuinely
        # unexpected exception in one plane can never skip the others nor
        # abort device discovery above.
    def _presences(self) -> None:
        """#820 : collecteurs de présence, hors du lot des appareils (#4262)."""
        if self.presence_store is not None:
            try:
                collect_local(self.presence_store, self.store)
            except Exception:  # noqa: BLE001 - one failing plane must not sink the cycle
                logger.warning("collector: collect_local failed", exc_info=True)
            try:
                collect_wan(self.presence_store, geo_enrich=enrich_origin)
            except Exception:  # noqa: BLE001
                logger.warning("collector: collect_wan failed", exc_info=True)
            try:
                collect_kbin(self.presence_store)
            except Exception:  # noqa: BLE001
                logger.warning("collector: collect_kbin failed", exc_info=True)

            # #820 whole-branch fix I1: bound the `wan` plane's unbounded
            # growth (spec §9 age-out) once per cycle, after this cycle's
            # collection so a just-seen IP is never pruned out from under
            # itself. Fail-safe: never allowed to sink the cycle.
            try:
                self.presence_store.prune_wan()
            except Exception:  # noqa: BLE001
                logger.warning("collector: prune_wan failed", exc_info=True)

            # #820 whole-branch fix C1: `alerts.evaluate()`/`load_config()`
            # were dead code — never called in production, so the tiered
            # alert engine never fired. Wire it into this SAME off-loop
            # cycle. `load_config() is None` (file absent/malformed) is the
            # feature's off-switch and must remain a silent no-op; any
            # other exception here (a malformed store row, a raising
            # mailer, ...) must never crash the cycle — `evaluate()` is
            # already internally fail-safe, this is belt-and-braces.
            try:
                config = load_config()
                if config is not None:
                    evaluate(
                        self.presence_store,
                        config,
                        send_alert,
                        now=time.time(),
                        state=self._alert_state,
                    )
            except Exception:  # noqa: BLE001
                logger.warning("collector: alert evaluate failed", exc_info=True)

    async def run_forever(self) -> None:
        """Call `cycle_once()` every `interval` seconds until cancelled.

        #817 whole-branch fix (I2, now board-critical): `cycle_once()` runs
        a blocking `subprocess.run(["ip","neigh",...])` discovery plus ~280
        SQLite upserts. On the board, nac is mounted in-process by the
        aggregator, so this loop shares its single event loop with ~110
        other modules — running `cycle_once()` inline would block ALL of
        them for the duration of every cycle (#808). Offload it to the
        default threadpool via `run_in_executor` so only a worker thread
        blocks, never the shared loop.
        """
        loop = asyncio.get_running_loop()
        try:
            while True:
                # #3178 : une exception d'un cycle (« database is locked »…) arrêtait la boucle POUR DE BON, sans un mot : l'instantané
                # restait vide et la page annonçait « 0 connecté ». Elle est journalisée, et le cycle suivant a lieu.
                try:
                    await loop.run_in_executor(None, self.cycle_once)
                except Exception:
                    logger.warning("collector: cycle en erreur, nouvel essai au prochain cycle", exc_info=True)
                await asyncio.sleep(self.interval)
        except asyncio.CancelledError:
            logger.info("collector: run_forever cancelled, exiting cleanly")
            raise

    def snapshot(self) -> list:
        """Return the most recently completed cycle's enriched device dicts."""
        return self._snapshot

    def _emit(self, event: str, dev: dict) -> None:
        """Webhook hook, no-op by default.

        Overridden by `main.py` at startup to fire the existing
        `_notify_webhooks()`; kept as a plain no-op here so `collector.py`
        never imports FastAPI/httpx and tests can capture events by
        swapping this attribute directly.
        """
        return None
