# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""Dictionnaire des mesures de la Vigie SOC (#4204) : ids uniques, libellés non partagés, chaque source cite une route qui
existe dans le code des API (vérification statique), route gardée par require_lecture, page vue-ensemble branchée."""
import ast
import re
from pathlib import Path

ICI = Path(__file__).resolve().parent
PAQ = ICI.parent
PKGS = PAQ.parent
SRC = (PAQ / "api" / "mesures.py").read_text(encoding="utf-8")
WAF = PKGS / "secubox-waf-ng" / "composants" / "waf" / "api" / "main.py"
ACTORD = PKGS / "secubox-toolbox-ng" / "cmd" / "sbx-actord" / "server.go"

# route servie → (fichier, déclaration qui la sert)
ROUTES = {
    "/api/v1/waf/stats": (WAF, '@app.get("/stats"'),
    "/api/v1/waf/bans": (WAF, '@app.get("/bans"'),
    "/api/v1/waf/bans/history": (WAF, '@app.get("/bans/history"'),
    "/api/v1/waf/campaigns": (WAF, '@app.get("/campaigns"'),
    "/api/v1/waf/populations": (WAF, '@app.get("/populations"'),
    "/api/v1/soc/situations": (PAQ / "api" / "situations.py", '@router.get("/situations")'),
    "/api/v1/soc/siem": (PAQ / "api" / "siem.py", '@router.get("")'),
    "/api/v1/actor/stats": (ACTORD, '"GET "+p+"/stats"'),
    "/api/v1/dpi/stats": (PKGS / "secubox-dpi" / "api" / "main.py", '@router.get("/stats")'),
}
CHAMPS = {"id", "libelle", "definition", "source", "fenetre", "unite", "deduplication", "fraicheur_s", "pages"}


def _mesures():
    ns = {}
    arbre = ast.parse(SRC)
    # évaluation sans fastapi : seuls _m et MESURES sont exécutés
    garde = [n for n in arbre.body if isinstance(n, ast.FunctionDef) and n.name == "_m"
             or isinstance(n, ast.Assign) and any(getattr(t, "id", "") == "MESURES" for t in n.targets)]
    exec(compile(ast.Module(body=garde, type_ignores=[]), "mesures", "exec"), ns)
    return ns["MESURES"]


def test_dictionnaire_coherent():
    M = _mesures()
    assert 18 <= len(M) <= 30
    ids = [m["id"] for m in M]
    assert len(ids) == len(set(ids))
    libelles = [m["libelle"] for m in M]
    assert len(libelles) == len(set(libelles)), "une étiquette partagée par deux id"
    for m in M:
        assert set(m) == CHAMPS, m["id"]
        assert re.fullmatch(r"[a-z0-9_]+", m["id"]) and m["definition"] and m["fenetre"] and m["unite"]
        assert isinstance(m["fraicheur_s"], int) and m["pages"]
        r = m["source"]["route"]
        assert r in ROUTES, r
        fichier, decl = ROUTES[r]
        assert decl in fichier.read_text(encoding="utf-8"), r
        assert m["source"]["champ"]


def test_route_gardee_et_montee():
    assert '@router.get("/mesures", dependencies=[Depends(require_lecture)])' in SRC
    assert "from secubox_core.auth import require_lecture" in SRC
    assert len(re.findall(r"@router\.", SRC)) == 1                    # une seule route, lecture
    main = (PAQ / "api" / "main.py").read_text(encoding="utf-8")
    assert "app.include_router(mesures.router)" in main


def test_page_lit_le_dictionnaire():
    page = (PAQ / "www" / "soc" / "vue-ensemble.html").read_text(encoding="utf-8")
    assert "'/api/v1/soc/mesures'" in page and "function selonDico(" in page
    ids = {m["id"] for m in _mesures()}
    for i in re.findall(r"\{id:'([a-z0-9_]+)',l:'", page):
        assert i in ids, i
    assert "typeof sum.wan==='string'" in page and "(la plus chargée)" in page
