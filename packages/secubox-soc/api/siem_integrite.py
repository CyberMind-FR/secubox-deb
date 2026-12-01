# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""
SBX-SIEM :: intégrité des paquets secubox (#4121).

Passage quotidien (root, oneshot, priorité basse) : `debsums -c` sur les paquets `secubox-*` installés (fichiers hors
configuration comparés aux sommes de dpkg). Résultat dans /var/lib/secubox/siem/integrite.json (root:secubox 0640) :
{ts, duree_s, paquets, ecarts: [{fichier, motif}], erreur}. Un fichier modifié ou manquant est un signal fort : une
édition à chaud ou une altération. Mesuré sur gk2 le 30/11 : 209 paquets, 2 min 19, aucun écart.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import time
from pathlib import Path
from typing import List, Tuple

SORTIE = Path(os.environ.get("SECUBOX_SIEM_DOSSIER", "/var/lib/secubox/siem")) / "integrite.json"
_MANQUANT = re.compile(r"missing file (\S+)")
_ENV = {**os.environ, "LC_ALL": "C", "LANG": "C"}


def paquets_installes() -> List[str]:
    sortie = subprocess.run(["dpkg-query", "-W", "-f", "${db:Status-Abbrev} ${Package}\n", "secubox-*"],
                            capture_output=True, text=True, env=_ENV, timeout=120).stdout
    return sorted(p[1] for p in (ligne.split() for ligne in sortie.splitlines()) if len(p) == 2 and p[0] == "ii")


def analyser(stdout: str, stderr: str) -> List[dict]:
    ecarts = [{"fichier": f.strip(), "motif": "modifie"} for f in stdout.splitlines() if f.strip().startswith("/")]
    ecarts += [{"fichier": m.group(1), "motif": "manquant"} for m in _MANQUANT.finditer(stderr)]
    return ecarts[:200]


def verifier(paquets: List[str]) -> Tuple[List[dict], str]:
    if not paquets:
        return [], "aucun paquet secubox installé"
    r = subprocess.run(["debsums", "-c", *paquets], capture_output=True, text=True, env=_ENV, timeout=3600)
    # debsums : 0 = rien, 2 = écarts trouvés ; autre code = échec de l'outil
    erreur = "" if r.returncode in (0, 2) else f"debsums code {r.returncode}"
    return analyser(r.stdout, r.stderr), erreur


def main() -> int:
    t0 = time.time()
    paquets = paquets_installes()
    try:
        ecarts, erreur = verifier(paquets)
    except (OSError, subprocess.SubprocessError) as e:
        ecarts, erreur = [], f"debsums indisponible : {type(e).__name__}"
    res = {"ts": time.time(), "duree_s": round(time.time() - t0), "paquets": len(paquets), "ecarts": ecarts,
           "erreur": erreur}
    SORTIE.parent.mkdir(parents=True, exist_ok=True)
    tmp = SORTIE.with_suffix(".tmp")
    tmp.write_text(json.dumps(res, ensure_ascii=False))
    os.chmod(tmp, 0o640)
    os.replace(tmp, SORTIE)
    print(json.dumps({k: v for k, v in res.items() if k != "ecarts"} | {"ecarts": len(ecarts)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
