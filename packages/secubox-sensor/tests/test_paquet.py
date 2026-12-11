# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4604 — page (Aurora, CSP du pilotage), catalogue en-US, unité, AppArmor, installation."""
import json
import re
from pathlib import Path

RACINE = Path(__file__).resolve().parent.parent
PAGE = (RACINE / "www" / "sensor" / "index.html").read_text(encoding="utf-8")


def test_page_statique():
    assert "SPDX-License-Identifier: LicenseRef-CMSD-1.0" in PAGE
    assert "sbxVue" in PAGE and "demo" in PAGE
    assert not re.search(r"<script[^>]*\bsrc\s*=", PAGE, re.I)      # un seul script intégré (empreinte CSP du maître)
    assert len(re.findall(r"<script\b", PAGE)) == 1
    for interdit in ("confirm(", "alert(", "prompt(", "lorem", "'POST'", '"POST"', "innerHTML", "eval("):
        assert interdit not in PAGE, interdit
    for route in ("etat", "flux", "appareils"):
        assert f"'{route}'" in PAGE
    assert "API='/api/v1/sensor/'" in PAGE and "sbx_token" in PAGE


def test_catalogue_en_us_complet():
    cat = json.loads((RACINE / "www" / "sensor" / "i18n" / "en-US.json").read_text(encoding="utf-8"))
    cles = set(re.findall(r'data-i18n="([^"]+)"', PAGE)) | set(re.findall(r"T\('([^']+)'", PAGE))
    assert cles - set(cat) == set()
    assert set(cat) - cles == set()


def test_unite_et_apparmor():
    u = (RACINE / "debian" / "secubox-sensor.service").read_text()
    for attendu in ("User=secubox-sensor", "--uds /run/secubox/sensor.sock", "AppArmorProfile=-secubox-sensor",
                    "MemoryMax=96M", "NoNewPrivileges=yes", "CapabilityBoundingSet=\n", "RestrictAddressFamilies=AF_UNIX",
                    "WorkingDirectory=/usr/lib/secubox/sensor", "IPAddressDeny=any"):
        assert attendu in u, attendu
    assert "RuntimeDirectory=" not in u and "User=root" not in u
    a = (RACINE / "apparmor" / "secubox-sensor").read_text()
    for attendu in ("profile secubox-sensor", "/etc/secubox-pilotage/relais.pub r,", "/run/secubox/ndpi/distributor.sock rw,",
                    "deny /etc/secubox/secrets/** rwklx,", "/run/secubox/p2p/wg-mesh-handshakes.json r,"):
        assert attendu in a, attendu
    assert "complain" not in a


def test_installation_identite_du_module():
    # module_courant (secubox_core.auth) : la route doit être servie depuis /usr/lib/secubox/sensor/ — sinon le porteur
    # délégué du pilotage (cible = « sensor ») est refusé.
    r = (RACINE / "debian" / "rules").read_text()
    assert "$(P)/usr/lib/secubox/sensor/api/" in r and "usr/share/secubox/www/sensor/" in r
    c = (RACINE / "debian" / "control").read_text()
    assert "Architecture: all" in c and "secubox-core (>= " in c and "Recommends: secubox-ndpid-engine" in c
    assert (RACINE / "debian" / "changelog").read_text().startswith("secubox-sensor (0.1.2-1~trixie1) trixie;")
    pi = (RACINE / "debian" / "postinst").read_text()
    assert "systemctl enable --now secubox-sensor.service" in pi and "secubox-ndpi" in pi
    assert "systemctl stop secubox-sensor.service" in (RACINE / "debian" / "prerm").read_text()
    menu = json.loads((RACINE / "menu.d" / "713-sensor.json").read_text())
    assert menu["id"] == "sensor" and menu["path"] == "/sensor/"
