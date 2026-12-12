# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Table exploit → modèle de device DeviceLab (#4685).

Quand le vivarium arme un pensionnaire, le modèle de device à cloner dépend de l'exploit du passage : un modèle
FIDÈLE de la famille (routeur UPnP Realtek, box GPON…) s'il existe vraiment dans DeviceLab, sinon le device
GÉNÉRIQUE qui détone la charge tirée. Table versionnée dans le paquet (devices.json), pas de choix implicite.
La présence réelle du modèle est tranchée à l'exécution (liste des modèles DeviceLab passée par l'appelant) :
déclarer une famille ici ne force rien tant que le modèle fidèle n'est pas présent."""
from __future__ import annotations

import json
from pathlib import Path

TABLE = Path(__file__).with_name("devices.json")
GENERIQUE = "generique"
_MODELE = __import__("re").compile(r"[a-z0-9][a-z0-9-]{0,62}$")


def charger(chemin: Path = TABLE) -> dict:
    """Table revalidée : 'defaut' et valeurs de 'familles' = noms de modèle LXC permis ([a-z0-9-]). Illisible/invalide
    ⇒ table minimale {defaut: generique, familles: {}} (aucun device fidèle)."""
    try:
        d = json.loads(Path(chemin).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"defaut": GENERIQUE, "familles": {}}
    defaut = d.get("defaut")
    if not (isinstance(defaut, str) and _MODELE.fullmatch(defaut)):
        defaut = GENERIQUE
    fam = {}
    for k, v in (d.get("familles") or {}).items() if isinstance(d.get("familles"), dict) else []:
        if isinstance(k, str) and isinstance(v, str) and _MODELE.fullmatch(v):
            fam[k] = v
    return {"defaut": defaut, "familles": fam}


def modele_pour(exploit_id: str | None, modeles_presents=(), table: dict | None = None) -> str:
    """Modèle à armer : le modèle fidèle de la famille de l'exploit s'il est PRÉSENT dans DeviceLab, sinon le défaut
    générique. Sans exploit reconnu ⇒ générique."""
    t = table if isinstance(table, dict) else charger()
    fidele = (t.get("familles") or {}).get(exploit_id) if exploit_id else None
    if fidele and fidele in set(modeles_presents):
        return fidele
    return t.get("defaut") or GENERIQUE
