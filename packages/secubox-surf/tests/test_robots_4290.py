# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4290 : les robots ne déclenchent plus de sortie vers l'amont ; /robots.txt est répondu localement."""
import asyncio
import warnings

warnings.simplefilter("ignore", SyntaxWarning)
from surf import serveur, rendu  # noqa: E402

FB = "facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)"
NAV = "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"


def test_robots_txt_local_pour_tous():
    for ua in (FB, NAV):
        code, entetes, corps = serveur.reponse_robot("/robots.txt", ua)
        assert code == 200 and b"Disallow: /" in corps
        assert ("x-robots-tag", "noindex, nofollow, noarchive") in entetes


def test_robots_refuses_navigateurs_et_rendu_admis():
    assert serveur.reponse_robot("/", FB)[0] == 403
    assert serveur.reponse_robot("/x", "meta-externalagent/1.1")[0] == 403
    assert serveur.reponse_robot("/", "Googlebot/2.1")[0] == 403
    assert serveur.reponse_robot("/", "") is None
    assert serveur.reponse_robot("/", NAV) is None
    assert serveur.reponse_robot("/", rendu._UA) is None


def _appel(hote, chemin, ua):
    envoye = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(ev):
        envoye.append(ev)
    scope = {"type": "http", "method": "GET", "path": chemin, "raw_path": chemin.encode(), "query_string": b"",
             "headers": [(b"host", hote.encode()), (b"user-agent", ua.encode())]}
    asyncio.run(serveur.app(scope, receive, send))
    return envoye


def test_app_ne_sort_pas_pour_un_robot(monkeypatch):
    def interdit(*_a, **_k):
        raise AssertionError("sortie vers l'amont")
    monkeypatch.setattr(serveur, "_client", interdit)
    ev = _appel("surf-www-example-com.gk2.secubox.in", "/robots.txt", FB)
    assert ev[0]["status"] == 200
    ev = _appel("surf-www-example-com.gk2.secubox.in", "/", FB)
    assert ev[0]["status"] == 403
