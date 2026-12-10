#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Faux sudo des tests de DeviceLab (#4637) : simule les verbes de secubox-devicelabctl ; aucun accès système réel,
aucun binaire réel lancé. Journal des appels : $FAUX_DIR/appels.jsonl (une ligne JSON par appel, verbe et arguments).

FAUX_SUDO_ECHEC=v1,v2 : ces verbes échouent (rc 1) ; FAUX_SUDO_ECHEC_UNE : échec à la première fois seulement ; FAUX_TRONQUEE_UNE : premier couche-haute tronqué ; FAUX_SUDO_LENT : verbes ralentis (0,3 s) ;
ligne « fin » au journal à la fin d'un verbe réussi ; tracer : $FAUX_DIR/trace.txt s'il existe.
FAUX_ETAT : sortie du verbe « etat » (défaut RUNNING). FAUX_COMPTEURS : sortie JSON du verbe « compteurs ».
redemarrer : lance $FAUX_DIR/apres-redemarrage.sh s'il existe.
c2-armer ID DEST MODE : pose c2-autorise-ID.json (relais) ou c2-canal-ID.json (canal), comme le vrai ctl.
c2-emuler : pose l'autorisation root c2-emule-ID.json ; c2-emule-retirer/c2-desarmer/c2-purger la retirent.
couche-haute : JSON du delta (comme sas_banc.diff) ; tracer : une ligne de strace hôte sur stderr."""
import json
import os
import shutil
import sys
from pathlib import Path

D = Path(os.environ["FAUX_DIR"])
racine = Path(os.environ["FAUX_RACINE"])
args = sys.argv[1:]
nom = Path(sys.argv[0]).name
# sudo -n CTL VERBE ARG... : le verbe est le 4e mot de la ligne de commande.
verbe = args[2] if nom == "sudo" and len(args) > 2 else ""
v = args[3:]
with open(D / "appels.jsonl", "a") as f:
    f.write(json.dumps({"cmd": nom, "args": args}) + "\n")
if nom != "sudo":
    sys.exit(0)
if verbe in os.environ.get("FAUX_SUDO_ECHEC_UNE", "").split(",") and not (D / f"echec-{verbe}").exists():
    (D / f"echec-{verbe}").touch()  # échoue UNE fois seulement
    sys.exit(1)
if verbe in os.environ.get("FAUX_SUDO_LENT", "").split(","):
    import time
    time.sleep(0.3)
if verbe in os.environ.get("FAUX_SUDO_ECHEC", "").split(","):
    print("échec simulé", file=sys.stderr)
    sys.exit(1)
clones = racine / "data/lxc/devicelab-clones"
if verbe == "creer":
    (clones / v[0] / "overlay/delta/etc").mkdir(parents=True)
    (clones / v[0] / "overlay/delta/etc/trace").write_bytes(b"ecrit-par-la-victime")
elif verbe == "etat":
    print(os.environ.get("FAUX_ETAT", "RUNNING"))
elif verbe == "veth":
    print("vethab12cd")
elif verbe == "couche-haute":
    import base64
    delta = clones / v[0] / "overlay/delta"
    fichiers, textes = [], []
    for f in sorted(delta.rglob("*")) if delta.is_dir() else []:
        if f.is_file():
            ch = "/" + str(f.relative_to(delta))
            fichiers.append({"chemin": ch, "taille": f.stat().st_size})
            textes.append({"chemin": ch, "contenu_b64": base64.b64encode(f.read_bytes()).decode()})
    tronquee = None
    if os.environ.get("FAUX_TRONQUEE_UNE") and not (D / "tronquee").exists():
        (D / "tronquee").touch()  # premier relevé seulement : tronqué
        tronquee = "max_entrees"
    print(json.dumps({"fichiers": fichiers, "tronquee": tronquee, "textes": textes}))
elif verbe == "tracer" and (D / "trace.txt").exists():
    sys.stderr.write((D / "trace.txt").read_text())
elif verbe == "tracer":
    print("1234 1700000000.000001 execve(\"/bin/busybox\", [\"sh\"], 0x0 /* 0 vars */) = 0", file=sys.stderr)
elif verbe == "compteurs" and os.environ.get("FAUX_COMPTEURS"):
    print(os.environ["FAUX_COMPTEURS"])
elif verbe == "redemarrer" and (D / "apres-redemarrage.sh").exists():
    import subprocess
    subprocess.run(["sh", str(D / "apres-redemarrage.sh")], check=False)
elif verbe == "c2-armer":  # I2 : le fichier dépend du mode, l'autre est retiré
    aut = racine / "run/secubox-devicelab-c2"
    aut.mkdir(parents=True, exist_ok=True)
    fichier, autre = ("c2-autorise", "c2-canal") if v[2] == "relais" else ("c2-canal", "c2-autorise")
    (aut / f"{autre}-{v[0]}.json").unlink(missing_ok=True)
    (aut / f"{fichier}-{v[0]}.json").write_text(json.dumps({"passage": v[0], "destination": v[1], "mode": v[2]}))
elif verbe == "c2-emuler":  # autorisation root du C2 émulé (comme le vrai ctl, après l'audit)
    aut = racine / "run/secubox-devicelab-c2"
    aut.mkdir(parents=True, exist_ok=True)
    (aut / f"c2-emule-{v[0]}.json").write_text(json.dumps({"passage": v[0], "commande_id": v[1], "sha256": v[2]}))
elif verbe in ("c2-emule-retirer", "c2-desarmer", "c2-purger"):
    aut = racine / "run/secubox-devicelab-c2"
    motifs = ("c2-emule-",) if verbe == "c2-emule-retirer" else ("c2-emule-", "c2-autorise-", "c2-canal-")
    for f in aut.glob("c2-*.json") if aut.is_dir() else []:
        if f.name.startswith(motifs) and (verbe == "c2-purger" or f.name.endswith(f"-{v[0]}.json")):
            f.unlink()
elif verbe == "detruire":
    shutil.rmtree(clones / v[0], ignore_errors=True)
with open(D / "appels.jsonl", "a") as f:
    f.write(json.dumps({"cmd": "fin", "args": args}) + "\n")
sys.exit(0)
