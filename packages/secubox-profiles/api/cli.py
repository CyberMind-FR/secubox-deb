# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""
SecuBox-Deb :: profiles — CLI secubox-profilectl
CyberMind — https://cybermind.fr

Phase 1 : `scan`, `status`, `diff` — lecture seule. Phase 3a ajoute `apply` et
`rollback` : root-only, dry-run par défaut (--yes pour agir réellement),
snapshot 4R avant toute action, un module à la fois, audit de chaque décision.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path

from . import apply, export, front_web, healthsync, manifest_edit, minuteurs, montee, nginxgen, wafsync
from .actuate import TIMED_OUT
from .audit import AUDIT_LOG
from .diff import (ProtectedViolation, changements_epingles,
                   epingles_encore_activees, plan_changes)
from .export import format_apt, format_json, format_pkglist, resolve_packages
from .lifecycle import effective_lifecycle
from .ecriture import ecrire_atomique
from .manifest import LIFECYCLES, WAKE_CLASSES, ManifestError, load_all
from .observe import Actual, is_on, load_route_values, load_routes, observe, observe_all
from .scan import charger_politique, discover, write_drafts
from .snapshot import SNAP_DIR
from .snapshot import read as read_snapshot
from .state import OFF, StateError, load_pins, load_profile, parse_profile

DEFAULT_ROOT = Path("/etc/secubox")
# `coupe` (#3218) : seules les unités secubox d'un service ou d'une minuterie, et un nom de profil actif sûr.
_UNITE_COUPABLE = re.compile(r"secubox-(?P<id>[a-z0-9][a-z0-9-]{0,62}(?:@[a-z0-9][a-z0-9_.-]{0,62})?)\.(?P<type>service|timer)")
_NOM_PROFIL = re.compile(r"[a-z0-9][a-z0-9_-]{0,40}")


def _paths(root: Path):
    return (root / "modules.d", root / "profiles",
            root / "profiles" / "pins.toml", root / "profiles" / "active")


def _observe_all(manifests, routes):
    """Point d'entrée partagé par `status`/`diff` (CLI) et par le calcul de
    cache de l'API web (voir api/web.py) — batché (observe.observe_all), pas
    une boucle observe() par module : sur 187 modules, la boucle coûtait
    ~46s (560 sous-process) contre <1s batché (mesuré sur la board). observe()
    module par module reste la référence (tests, sondage d'un seul module) ;
    ce wrapper n'en change pas le contrat, seulement le coût."""
    return observe_all(manifests, routes=routes)


def _active_profile_name(root: Path, override: str | None) -> str | None:
    if override:
        return override
    _, _, _, active = _paths(root)
    if active.exists():
        name = active.read_text(encoding="utf-8").strip()
        return name or None
    return None


def _load_profile_or_none(root: Path, name: str | None):
    if not name:
        return None
    _, prof_dir, _, _ = _paths(root)
    p = prof_dir / f"{name}.toml"
    if not p.exists():
        raise StateError(f"profil inconnu: {name} ({p} absent)")
    return load_profile(p)


def _cmd_status(args) -> int:
    root = Path(args.root)
    mod_dir, _, _, _ = _paths(root)
    manifests = load_all(mod_dir)
    routes = load_routes()
    actuals = _observe_all(manifests, routes)
    rows = []
    for mid, m in sorted(manifests.items()):
        a = actuals.get(mid, Actual())
        rows.append({
            "id": mid, "category": m.category, "runtime": m.runtime,
            "exposure": m.exposure, "priority": m.priority,
            "protected": m.protected, "on": is_on(a), "rss_kb": a.rss_kb,
            # #3349 : état brut, pour qui photographie les modules activés OU actifs (bascule d'interface du pilotage)
            "enabled": a.enabled, "active": a.active, "lxc_running": a.lxc_running,
        })
    if args.json:
        print(json.dumps({"modules": rows}, ensure_ascii=False))
        return 0
    for r in sorted(rows, key=lambda r: (-r["priority"], r["id"])):
        rss = f"{r['rss_kb'] / 1024:.0f} Mo" if r["rss_kb"] else "—"
        print(f"{'🟢' if r['on'] else '⚫'} {r['id']:<20} {r['category']:<9} "
              f"{r['runtime']:<7} {r['exposure']:<9} prio={r['priority']:<3} {rss:>8}"
              f"{'  🔒' if r['protected'] else ''}")
    return 0


def _cmd_diff(args) -> int:
    root = Path(args.root)
    mod_dir, prof_dir, pins_file, _ = _paths(root)
    manifests = load_all(mod_dir)
    profile = _load_profile_or_none(root, _active_profile_name(root, args.profile))
    # Minuteries et protégés coupés par le profil (#3218) : le même plan que celui d'apply.
    manifests, profile = minuteurs.etendre(manifests, profile, prof_dir)
    pins = load_pins(pins_file)
    actuals = _observe_all(manifests, load_routes())
    changes = plan_changes(manifests, profile, pins, actuals)
    payload = [{"id": c.id, "action": c.action, "priority": c.priority,
                "reason": c.reason} for c in changes]
    if args.json:
        print(json.dumps({"changes": payload}, ensure_ascii=False))
        return 0
    if not changes:
        print("✅ rien à changer — l'état réel correspond déjà au profil.")
        return 0
    print(f"{len(changes)} changement(s) — Phase 1 n'applique rien :")
    for c in changes:
        print(f"  {'⛔ stop ' if c.action == 'stop' else '▶️  start'} {c.id:<20} ({c.reason})")
    return 0


def _audit_front_web(res: dict, profile) -> None:
    """Décision de sécurité (exposition nginx, agrégateur) écrite dans le journal d'audit ; rien quand rien n'a changé."""
    if res.get("action") == "rien":
        return
    from .audit import record
    record({"ts": _now_iso(), "event": "profiles_front_web", "profil": getattr(profile, "name", None),
            "action": res.get("action"), "ok": bool(res.get("ok"))}, path=AUDIT_LOG)
    if not res.get("ok"):
        print(f"front web : {res.get('action')} en échec, configuration d'origine rendue ({res.get('nginx', '')})",
              file=sys.stderr)


def _now_iso() -> str:
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def noter_profil_actif(root: Path, nom: str) -> None:
    """Sans ce fichier, le hub ne voit aucun profil actif et `menu_off` reste sans effet : le menu d'une box appliquée
    en ligne de commande (premier pas) montrait des modules arrêtés, qui répondaient 404 (#3467)."""
    actif = _paths(root)[3]
    ecrire_atomique(actif, nom + "\n", mode=0o644)  # #4315 : fsync + replace


def _cmd_apply(args) -> int:
    if not _running_as_root():
        print("apply doit être lancé en root (il pilote systemd/LXC/haproxy).",
              file=sys.stderr)
        return 1
    root = Path(args.root)
    mod_dir, prof_dir, pins_file, _ = _paths(root)
    # MONTÉE DE NIVEAU (#3428) : une box livrée en profil d'amorçage (lite) n'a pas les modules d'isp/full.
    # Avant l'apply, le méta-paquet du profil demandé est installé par apt (sans délai, audité) puis les
    # manifestes des nouveaux modules sont dérivés (scan sans --force). Sans réseau : message clair, rien
    # changé, RC_DIFFERE — premier pas continue avec le profil actuel. Jamais en mode épingles ni --only.
    if args.profile and not args.only and not getattr(args, "pins_only", False):
        _load_profile_or_none(root, args.profile)  # profil inconnu : refus AVANT d'installer quoi que ce soit
        paquet = montee.meta_paquet(args.profile)
        if not args.yes:
            if paquet and not montee.est_installe(paquet):
                print(f"ℹ️  {paquet} absent : `--yes` l'installera par apt avant d'appliquer le profil.")
        else:
            rc_m, msg, neuf = montee.installer(args.profile)
            if rc_m != 0:
                if args.json:
                    print(json.dumps({"status": "deferred", "reason": msg}, ensure_ascii=False))
                print(f"⚠️  {msg}", file=sys.stderr)
                return rc_m
            print(f"📦 {msg}")
            if neuf:
                _cmd_scan(argparse.Namespace(root=args.root, force=False))
    manifests = load_all(mod_dir)
    profile = _load_profile_or_none(root, _active_profile_name(root, args.profile))
    # Minuteries (`minuteurs_off`) et protégés coupés (`proteges_off`) du profil (#3218), pour ce plan seulement.
    manifests, profile = minuteurs.etendre(manifests, profile, prof_dir)
    pins = load_pins(pins_file)
    routes = load_routes()
    actuals = _observe_all(manifests, routes)
    plan = plan_changes(manifests, profile, pins, actuals)
    if args.only:
        keep = set(args.only)
        plan = [c for c in plan if c.id in keep]
    if getattr(args, "pins_only", False):
        # N'EXECUTER QUE CE QUE L'OPERATEUR A EXPLICITEMENT EPINGLE SUR 'off'
        # (#1028). Le plan complet, lui, emporterait aussi tout ce qui est
        # simplement absent du profil — soixante-neuf arrets sur gk2, ce qui
        # n'est pas une operation qu'une minuterie doit decider.
        #
        # ON FILTRE LE PLAN, ON NE LE REPLANIFIE PAS : un second planificateur
        # « special epingles » finirait par diverger de celui-ci, sur la
        # protection des modules ou sur un cas limite.
        plan = changements_epingles(plan, pins, OFF)
        # ET CE QUE LE PLAN NE VOIT PAS : un module epingle 'off', arrete, mais
        # reste `enabled` reviendra au prochain demarrage. `is_on` vaut
        # `enabled ET active`, donc il passe pour deja eteint et rien n'est
        # planifie pour lui — la decision de l'operateur ne tient alors que
        # jusqu'au reboot.
        deja = {c.id for c in plan}
        plan += [c for c in epingles_encore_activees(manifests, pins, actuals)
                 if c.id not in deja]
    # load_route_values() (dict domaine -> [host, port]), PAS `routes` (le set
    # de load_routes() utilisé ci-dessus pour observer portal_routed) : le
    # snapshot doit capturer la vraie valeur de route pour qu'un rollback
    # puisse la restaurer (voir observe.load_route_values).
    routes_map = load_route_values()
    # run=apply.apply_plan (attribut du module, pas le nom importé) — même
    # raison que export._run plus haut : un monkeypatch de api.apply.apply_plan
    # après l'import ne changerait pas un nom lié via `from .apply import
    # apply_plan` (référence figée à l'import), donc les tests qui patchent
    # l'attribut du module ne seraient jamais vus par ce module.
    report = apply.apply_plan(plan, manifests, actuals, run=_run, observe=observe,
                              now=_now_iso(), routes=routes_map, snap_root=SNAP_DIR,
                              audit_path=AUDIT_LOG, apply=args.yes)
    if not args.yes:
        if args.json:
            print(json.dumps({"status": "planned", "changed": [c.id for c in plan]}))
        elif not plan:
            print("✅ rien à changer.")
        else:
            print(f"{len(plan)} changement(s) — dry-run (ajoutez --yes pour appliquer) :")
            for c in plan:
                print(f"  {'⛔ stop ' if c.action == 'stop' else '▶️  start'} {c.id:<20} ({c.reason})")
        return 0
    # #3126 L5 tâche 7 : front web réduit du profil léger (page d'état seule, agrégateur en relais pur), ou retour au
    # front web d'origine pour tout autre profil — seulement après un apply complet, jamais en mode épingles.
    # R-L5-34 : un allègement défait (nginx -t) rend 2 — le marqueur lu par l'agent (Interface = distante) n'est pas posé.
    front_ok = True
    if report.status == "applied" and not getattr(args, "pins_only", False) and not args.only:
        res_front = front_web.appliquer(profile, run=_run)
        _audit_front_web(res_front, profile)
        front_ok = bool(res_front.get("ok"))
        if args.profile:
            noter_profil_actif(root, args.profile)
    if args.json:
        print(json.dumps({"status": report.status, "changed": report.changed,
                          "failed": report.failed, "rolled_back": report.rolled_back}))
    else:
        print(f"apply: {report.status} — changed={report.changed} "
              f"failed={report.failed} rolled_back={report.rolled_back}")
    return 0 if report.status == "applied" and front_ok else 2


def _ouvrir_sans_lien(chemin: Path) -> int:
    """Descripteur du dossier `chemin`, ouvert depuis / composant par composant sans suivre aucun lien."""
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in Path(os.path.abspath(chemin)).parts[1:]:
            suivant = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = suivant
    except OSError:
        os.close(fd)
        raise
    return fd


def _lire_borne(nom: str, dossier_fd: int, maximum: int = 1 << 20) -> str | None:
    """Texte d'un fichier ORDINAIRE du dossier ouvert, lu sans suivre de lien ni bloquer ; None sinon. Le dossier des
    profils appartient au compte secubox : une FIFO posée à la place de `active` ou d'un profil bloquerait le postinst."""
    try:
        fd = os.open(nom, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dossier_fd)
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        donnees = os.read(fd, maximum + 1)
        return donnees.decode("utf-8") if len(donnees) <= maximum else None
    except (OSError, UnicodeDecodeError):
        return None
    finally:
        os.close(fd)


def _cmd_coupe(args) -> int:
    """0 si le profil ACTIF coupe explicitement cette unité (minuterie de `minuteurs_off`, protégé de `proteges_off`),
    1 sinon (aucun profil actif compris), 2 si l'unité ou le profil actif est invalide. Pour le postinst (root) : ne
    pas réactiver à chaque mise à jour ce que le profil actif a coupé (#3218). Un module simplement absent de `on`
    n'est pas « coupé » ici. La racine puis `profiles/` sont ouverts sans suivre de lien, et lus relativement."""
    m = _UNITE_COUPABLE.fullmatch(args.unite)
    if not m:
        print(f"unité invalide : {args.unite!r}", file=sys.stderr)
        return 2
    try:
        racine_fd = _ouvrir_sans_lien(Path(args.root))
        try:
            prof_fd = os.open("profiles", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=racine_fd)
        finally:
            os.close(racine_fd)
    except OSError:
        return 1                                       # pas de dossier de profils sûr : rien n'est coupé
    try:
        nom = (_lire_borne("active", prof_fd, 256) or "").strip()
        texte = _lire_borne(f"{nom}.toml", prof_fd) if _NOM_PROFIL.fullmatch(nom) else None
    finally:
        os.close(prof_fd)
    if texte is None:
        return 1
    prof = parse_profile(texte, Path(args.root) / "profiles" / f"{nom}.toml")
    coupe = m["id"] in (prof.minuteurs_off if m["type"] == "timer" else prof.proteges_off)
    if args.json:
        print(json.dumps({"unite": args.unite, "profil": nom, "coupe": coupe}))
    return 0 if coupe else 1


def _cmd_rollback(args) -> int:
    if not _running_as_root():
        print("rollback doit être lancé en root.", file=sys.stderr)
        return 1
    root = Path(args.root)
    mod_dir, _, _, _ = _paths(root)
    manifests = load_all(mod_dir)
    snap = read_snapshot(args.target, root=SNAP_DIR)
    # Les minuteries qu'un apply a basculées (#3218) sont dans le snapshot sous `minuteur:<id>` : sans leur
    # pseudo-manifeste, le retour arrière les ignorerait.
    manifests.update(minuteurs.manifestes_du_snapshot(snap))
    routes = load_routes()
    actuals = _observe_all(manifests, routes)
    # apply.rollback_to (attribut du module) — même raison que apply.apply_plan
    # ci-dessus : `rollback_to` n'était même pas importé ici avant ce correctif
    # (NameError garanti au premier `rollback --yes` réel, non couvert par les
    # tests CLI actuels qui ne testent que `apply`).
    # routes= doit être le dict domaine -> [host, port] (load_route_values), pas
    # le set de load_routes() utilisé ci-dessus pour observer portal_routed —
    # sinon rollback_to ne peut jamais restaurer la route d'un module portail.
    report = apply.rollback_to(snap, manifests, actuals, run=_run, observe=observe,
                               now=_now_iso(), routes=load_route_values(),
                               snap_root=SNAP_DIR, audit_path=AUDIT_LOG, apply=args.yes)
    if args.json:
        print(json.dumps({"status": report.status, "changed": report.changed,
                          "failed": report.failed, "rolled_back": report.rolled_back,
                          "target": args.target}))
    else:
        print(f"rollback[{args.target}]: {report.status} — changed={report.changed}")
    return 0 if report.status in ("applied", "planned") else 2


def _cmd_export(args) -> int:
    root = Path(args.root)
    mod_dir, _, pins_file, _ = _paths(root)
    manifests = load_all(mod_dir)
    profile = _load_profile_or_none(root, args.profile)  # StateError -> rc 2 if unknown
    pins = load_pins(pins_file)
    actuals = _observe_all(manifests, load_routes())
    rss_kb = {mid: (a.rss_kb or 0) for mid, a in actuals.items()}
    # run=export._run (attribut, pas la valeur par défaut de resolve_packages)
    # pour que le monkeypatch de export._run dans les tests (et un futur run
    # alternatif) soit bien pris en compte : le défaut de resolve_packages a
    # été figé à l'import de export.py, une réaffectation de export._run après
    # coup ne le changerait pas si on ne passait pas explicitement l'attribut.
    result = resolve_packages(manifests, profile, pins, run=export._run, rss_kb=rss_kb)
    if result.unresolved:
        print("⚠️  paquet introuvable pour: " + ", ".join(result.unresolved)
              + " — exclus de la liste (installateur incomplet).", file=sys.stderr)
    fmt = {"pkglist": format_pkglist, "apt": format_apt, "json": format_json}[args.format]
    print(fmt(result))
    return 0


def _lxc_installe() -> bool:
    """Vrai si un outil LXC est présent : alors seulement un échec de lxc-ls est indéterminé (#3603)."""
    import shutil
    return any(shutil.which(o) for o in ("lxc-ls", "lxc-start"))


def _running_as_root() -> bool:
    return os.geteuid() == 0


def _cmd_scan(args) -> int:
    root = Path(args.root)
    mod_dir, _, _, _ = _paths(root)

    rc, out = _run(["systemctl", "list-unit-files", "secubox-*.service",
                    "--no-legend", "--plain"])
    # rc=None (n'a pas pu s'exécuter) ou rc!=0 (a répondu par un échec) sont
    # tous deux des cas indéterminés : on ne peut pas distinguer "aucune unit
    # secubox-*" (out="", rc=0, cas normal) de "systemctl a échoué" sans
    # regarder rc. Continuer sur out="" écrirait silencieusement zéro
    # manifeste en laissant croire que le scan a réussi.
    if rc != 0:
        print(f"⚠️  systemctl list-unit-files a échoué (rc={rc!r}) — impossible "
              "d'énumérer les units secubox-*.service. scan ne peut pas "
              "produire un inventaire fiable dans cet état ; corrigez systemd "
              "puis relancez `scan`.", file=sys.stderr)
        return 1
    units = [line.split()[0] for line in out.splitlines() if line.strip()]

    # lxc-ls non-root répond rc=0 avec une sortie vide (silencieuse) plutôt
    # qu'une erreur — indistinguable d'une box sans conteneur. Sur cette box
    # (24 conteneurs LXC), ça déclasserait silencieusement tous les modules
    # LXC en runtime="native" dans un manifeste qui fait ensuite autorité :
    # Phase 3 ne lancerait alors jamais `lxc-stop` sur eux. On refuse plutôt
    # que d'écrire un inventaire qu'on sait potentiellement faux.
    if not _running_as_root():
        print("⚠️  scan doit être lancé en root : sans privilèges, `lxc-ls` "
              "renvoie une liste vide (rc=0, pas une erreur) et scan "
              "dériverait à tort tous les conteneurs LXC en runtime=\"native\" "
              "dans un manifeste qui fait ensuite autorité (Phase 3 ne "
              "lancerait alors jamais `lxc-stop` sur ces modules). Relancez "
              "`scan` en root (sudo).", file=sys.stderr)
        return 1

    # #3603 : LXC NON INSTALLÉ (ni lxc-ls ni lxc-start, profil mobile/minimal) = aucun conteneur ne peut tourner :
    # l'inventaire « aucun LXC » est alors exact, pas un repli. Un lxc-ls présent qui échoue reste un refus (ci-dessous).
    if not _lxc_installe():
        rc, out = 0, ""
    else:
        rc, out = _run(["lxc-ls", "-1"])
    # Même raisonnement que ci-dessus pour list-unit-files : rc=None ou
    # rc!=0 est indéterminé, jamais silencieusement traité comme "aucun
    # conteneur". La conséquence d'un mauvais repli ici est sévère (tous les
    # modules LXC dérivés en "native") : on abandonne plutôt que d'écrire.
    if rc != 0:
        print(f"⚠️  lxc-ls a échoué (rc={rc!r}) — impossible de déterminer "
              "quels modules tournent en conteneur LXC. Continuer "
              "dériverait tous les modules LXC en runtime=\"native\" dans un "
              "manifeste qui fait ensuite autorité (Phase 3 ne lancerait "
              "alors jamais `lxc-stop`). Corrigez lxc-ls (paquet lxc "
              "installé ? PATH ?) puis relancez `scan`.", file=sys.stderr)
        return 1
    lxc_names = {n.strip() for n in out.splitlines() if n.strip()}
    # load_routes() renvoie None quand le fichier de routes existe mais est
    # illisible/corrompu (indéterminable, distinct de "aucune route" = set()).
    # discover() attend un set() ferme (voir scan._route_for) donc on retombe
    # sur "aucune route connue" pour ne pas planter — MAIS ce repli fait
    # dériver `exposure` vers le bas (public -> lan/internal) pour tout module
    # routé, silencieusement, et scan n'écrase pas sans --force : la valeur
    # dégradée resterait autoritaire. On prévient donc l'opérateur sur stderr
    # dans ce seul cas (fichier présent mais illisible), jamais quand le
    # fichier est simplement absent (cas normal, routes = set()).
    routes = load_routes()
    if routes is None:
        print("⚠️  fichier de routes WAF illisible/corrompu — exposure peut être "
              "sous-évaluée pour les modules routés (public -> lan/internal). "
              "Corrigez le fichier de routes puis relancez `scan --force`.",
              file=sys.stderr)
        routes = set()
    # Politique de cycle de vie. Sans elle, tout module decouvert retombe sur
    # `always-on` et le sleeper n'a rien a endormir — ce qui etait le cas sur
    # toute image neuve (#1308). Absente ou illisible, elle rend {} et on
    # garde ce defaut sur : ne rien savoir ne justifie pas d'endormir.
    politique = charger_politique()
    if politique:
        print(f"politique de cycle de vie : {politique['source']} "
              f"({len(politique['lifecycle'])} module(s))")
    else:
        print("aucune politique de cycle de vie — tout reste always-on")
    manifests = discover(units=units, lxc_names=lxc_names, routes=routes,
                         politique=politique)
    ids = {i.strip() for i in (getattr(args, "ids", "") or "").split(",") if i.strip()}
    if ids:
        # #4315 : régénérer les seuls manifestes vides, sans dériver au passage
        # les modules jamais scannés sur cette box (84 sur gk6 au premier essai).
        manifests = [m for m in manifests if m.id in ids]
    written = write_drafts(manifests, mod_dir, force=args.force)
    skipped = len(manifests) - len(written)
    print(f"{len(manifests)} module(s) découvert(s) — {len(written)} manifeste(s) écrit(s), "
          f"{skipped} conservé(s) (déjà présents ; --force pour écraser).")
    return 0


_RUN_TIMEOUT_S = 30  # was 15: --no-block native commands return at once; the
# extra headroom is for lxc-start/lxc-stop (no --no-block flag) so the container
# CLI usually finishes before we give up and defer to wait_state.


def _run(argv: list[str]) -> tuple[int | None, str]:
    """rc=None = la commande n'a PAS pu s'exécuter (OSError) — jamais un faux
    succès. rc=TIMED_OUT = elle a bien démarré mais n'a pas répondu dans le
    délai (subprocess.TimeoutExpired) : pour lxc-start/lxc-stop (sans --no-block)
    ce n'est PAS un échec, c'est wait_state qui tranche sur l'état observé.
    Même contrat de lecture-seule côté observe._run_cmd (qui, lui, garde
    timeout->None : une sonde qui traîne reste indéterminée)."""
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=_RUN_TIMEOUT_S)
        return p.returncode, p.stdout
    except subprocess.TimeoutExpired:
        return TIMED_OUT, ""
    except OSError:
        return None, ""


def _cmd_set_lifecycle(args) -> int:
    """Fixe le niveau d'éveil (lifecycle + wake_class) d'UN module dans son
    manifeste, puis resynchronise les fichiers dérivés (on-demand-vhosts pour
    sbxwaf, sleepable-modules pour health/sleeper) afin que le changement
    prenne effet. Écrit /etc/secubox/modules.d/<mod>.toml (root) — d'où le
    besoin de root (délégué par le panel via webui→ctl). Refuse module
    inconnu / valeur hors énum (rc=3, report JSON) sans rien écrire.

    Les chemins de resync sont dérivés de --root (root/waf/on-demand-vhosts.json,
    root/health/sleepable-modules.json) : en prod root=/etc/secubox donne
    exactement les chemins réels ; sous un --root de test ils sont isolés (comme
    modules.d/profiles), sans toucher /etc/secubox."""
    if not _running_as_root():
        print("set-lifecycle doit être lancé en root (il écrit le manifeste + resync).",
              file=sys.stderr)
        return 1
    root = Path(args.root)
    mod_dir, _prof_dir, _pins, _active = _paths(root)
    manifests = load_all(mod_dir)
    # lifecycle/wake_class sont déjà bornés par argparse (choices=) + revalidés
    # dans manifest_edit.set_lifecycle ; ici seul le module (positionnel libre)
    # peut être inconnu.
    m0 = manifests.get(args.module)
    reason = None
    if m0 is None:
        reason = "unknown"
    elif m0.protected:
        # Défense en profondeur (le panel refuse déjà 409) : ne pas réécrire le
        # manifeste d'un module protégé, forcé always-on de toute façon.
        reason = "protected"
    if reason is not None:
        refused = {"status": "refused", "module": args.module, "reason": reason}
        print(json.dumps(refused) if args.json else f"refusé: {reason}",
              file=sys.stdout if args.json else sys.stderr)
        return 3

    manifest_edit.set_lifecycle(mod_dir / f"{args.module}.toml",
                                lifecycle=args.lifecycle, wake_class=args.wake_class)
    # Recharge avec les nouvelles valeurs, puis resync les fichiers dérivés.
    manifests = load_all(mod_dir)
    ondemand = wafsync.write_ondemand(manifests=manifests,
                                      out_path=root / "waf" / "on-demand-vhosts.json")
    sleepable = healthsync.write_sleepable(manifests=manifests,
                                           out_path=root / "health" / "sleepable-modules.json")
    # Câble le splash phase-2 dans le vhost nginx des on-demand (best-effort :
    # un échec nginx -t ne doit pas faire échouer le changement de niveau
    # d'éveil, qui a déjà réussi — la ligne d'include reste rejouable via
    # `secubox-wakectl nginx-sync`). Chemins de test dérivés de --root.
    nginx_wired: list[str] = []
    if root == DEFAULT_ROOT:
        try:
            nrep = nginxgen.sync_and_reload(
                manifests=manifests, sites_dir=Path("/etc/nginx/sites-available"), run=_run)
            nginx_wired = nrep["wired"]
        except OSError:
            pass
    m = manifests[args.module]
    report = {"status": "set", "module": args.module,
              "lifecycle": m.lifecycle, "wake_class": m.wake_class,
              "effective_lifecycle": effective_lifecycle(m),
              "ondemand_vhosts": ondemand, "sleepable": sleepable,
              "nginx_wired": nginx_wired}
    if args.json:
        print(json.dumps(report))
    else:
        print(f"set-lifecycle[{args.module}]: {m.lifecycle}/{m.wake_class} "
              f"(effectif {effective_lifecycle(m)}) — {len(ondemand)} on-demand, "
              f"{len(sleepable)} sleepable")
    return 0


def _cmd_releve(args) -> int:
    """Relevé de validation (#3212), écrit pour annuaire (signature, maillage) et pour l'API locale."""
    from collections import Counter

    from . import validation
    chemin = validation.chemin_releve()
    r = validation.releve(Path(args.root), chemin)
    resume = {"chemin": str(chemin), "profil_actif": r["profil_actif"], "paquets": len(r["paquets"]),
              "partiel": r["partiel"], "etats": dict(Counter(x["etat"] for x in r["paquets"]))}
    if args.json:
        print(json.dumps(resume, ensure_ascii=False))
    else:
        etats = ", ".join(f"{k} {n}" for k, n in sorted(resume["etats"].items()))
        partiel = f" — PARTIEL : {', '.join(r['partiel'])}" if r["partiel"] else ""
        print(f"{resume['paquets']} paquets ({etats}), profil {r['profil_actif'] or 'aucun'} → {chemin}{partiel}")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="secubox-profilectl",
        description="Inventaire, diff et application des profils de modules SecuBox.")
    p.add_argument("--root", default=str(DEFAULT_ROOT),
                   help="racine de config (défaut: /etc/secubox)")
    sub = p.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("status", help="état et coût de chaque module")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=_cmd_status)

    sp = sub.add_parser("diff", help="ce qu'un profil changerait (n'applique rien)")
    sp.add_argument("--profile", default=None)
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=_cmd_diff)

    sp = sub.add_parser("scan", help="dériver les manifestes du réel")
    sp.add_argument("--force", action="store_true",
                    help="écraser les manifestes existants (ils font autorité par défaut)")
    sp.add_argument("--ids", default="",
                    help="n'écrire que ces modules (liste séparée par des virgules) ; "
                         "le postinst #4315 ne régénère que les manifestes vides retirés")
    sp.set_defaults(func=_cmd_scan)

    sp = sub.add_parser("export", help="liste des paquets des modules actifs d'un profil")
    sp.add_argument("profile", help="nom du profil à exporter")
    sp.add_argument("--format", choices=["pkglist", "apt", "json"], default="pkglist")
    sp.set_defaults(func=_cmd_export)

    sp = sub.add_parser("apply", help="applique un profil (dry-run par défaut ; --yes pour agir)")
    sp.add_argument("--profile", default=None)
    sp.add_argument("--only", action="append", default=[],
                    help="restreindre aux modules nommés (répétable) — validation module par module")
    sp.add_argument("--yes", action="store_true", help="agir réellement")
    sp.add_argument("--pins-only", dest="pins_only", action="store_true",
                    help="n'appliquer que les épingles 'off' — sûr à répéter, "
                         "n'allume rien et n'éteint que ce qui est explicitement épinglé")
    sp.add_argument("--json", action="store_true", help="rapport JSON sur stdout")
    sp.set_defaults(func=_cmd_apply)

    sp = sub.add_parser("rollback", help="restaure un snapshot (R1..R4 ; --yes pour agir)")
    sp.add_argument("--target", default="R1", choices=["R1", "R2", "R3", "R4"])
    sp.add_argument("--yes", action="store_true")
    sp.add_argument("--json", action="store_true", help="rapport JSON sur stdout")
    sp.set_defaults(func=_cmd_rollback)

    sp = sub.add_parser("coupe", help="le profil actif coupe-t-il cette unité ? (rc 0 oui, 1 non ; pour les postinst)")
    sp.add_argument("unite", help="secubox-<id>.service ou secubox-<id>.timer")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=_cmd_coupe)

    sp = sub.add_parser("set-lifecycle",
                        help="fixe le niveau d'éveil d'un module (lifecycle + wake_class) + resync")
    sp.add_argument("module")
    sp.add_argument("--lifecycle", required=True, choices=list(LIFECYCLES))
    sp.add_argument("--wake-class", dest="wake_class", required=True, choices=list(WAKE_CLASSES))
    sp.add_argument("--json", action="store_true", help="rapport JSON sur stdout")
    sp.set_defaults(func=_cmd_set_lifecycle)

    sp = sub.add_parser("releve", help="relevé de validation de cette box (profil attendu, paquets, services, "
                                          "ressources ; #3212)")
    sp.add_argument("--json", action="store_true", help="résumé JSON sur stdout")
    sp.set_defaults(func=_cmd_releve)

    args = p.parse_args(argv)
    try:
        return args.func(args)
    except (ManifestError, StateError) as exc:
        print(f"erreur: {exc}", file=sys.stderr)
        return 2
    except (ProtectedViolation, apply.ApplyError) as exc:
        # apply.ApplyError = refus ceinture-bretelles d'apply_plan (STOP d'un
        # protégé) — même classe « décision de sécurité refusée » que
        # ProtectedViolation ; un rc propre, jamais un traceback brut sur la board.
        print(f"refusé: {exc}", file=sys.stderr)
        return 3
    except (OSError, ValueError) as exc:
        # Route/snapshot JSON corrompu ou illisible en pré-flight (avant la
        # boucle apply/rollback, ex. snapshot.capture) : json.JSONDecodeError
        # est un ValueError, pas un OSError — sans ce handler ça remontait en
        # traceback brut sur la board au lieu d'un rc propre.
        print(f"erreur: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
