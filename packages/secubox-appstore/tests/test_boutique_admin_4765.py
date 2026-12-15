# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4765 : la boutique vit dans l'admin webui ; boutique.<domaine> n'est plus qu'une redirection."""
import json
import re
from pathlib import Path

P = Path(__file__).resolve().parents[1]
VHOST = (P / "nginx/boutique.vhost.conf").read_text()
PAGE = (P / "www/appstore/boutique.html").read_text()


def test_vhost_redirection_seule_sans_api_ni_page():
    assert "listen 9080;" in VHOST
    assert "return 301 https://admin.$sbx_boutique_dom/appstore/boutique.html;" in VHOST
    for interdit in ("proxy_pass", "root ", "try_files", "/api/", "frame-ancestors"):
        assert interdit not in VHOST, interdit


def test_vhost_domaine_capture_restreint():
    m = re.search(r"server_name\s+(\S+);", VHOST)
    assert m and m.group(1) == r"~^boutique\.(?<sbx_boutique_dom>[a-z0-9.-]+)$"


def test_entree_de_menu_admin():
    m = json.loads((P / "menu.d/581-boutique.json").read_text())
    assert m["path"] == "/appstore/boutique.html" and m["requires"] == ["secubox-appstore"]
    assert "581-boutique.json" in (P / "debian/rules").read_text()


def test_page_charge_la_barre_laterale_sous_admin_hors_iframe():
    assert '<nav class="sidebar" id="sidebar"></nav>' in PAGE
    assert "location.pathname.indexOf('/appstore/')===0&&!Q.get('embed')" in PAGE
    assert "sb.src='/shared/sidebar.js'" in PAGE
    assert "//hall.'" not in PAGE  # plus de connexion par le Hall de boutique.<domaine>


def test_postinst_pose_vhost_route_waf_et_haproxy_apres_nginx_t():
    postinst = (P / "debian/postinst").read_text()
    i = postinst.index("boutique.conf")
    assert postinst.index("nginx -t", i) < postinst.index("secubox-waf-route") < postinst.index("haproxyctl vhost add")
    assert "sbxwaf_inspector" in postinst  # la redirection passe elle aussi par le WAF
