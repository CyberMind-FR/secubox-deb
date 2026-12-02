# SPDX-License-Identifier: LicenseRef-CMSD-1.0
"""#4223 : le serveur nginx des défis ACME (:8880) est livré, activé par le postinst avec nginx -t et retour arrière."""
from pathlib import Path

RACINE = Path(__file__).resolve().parents[1]


def lire(rel):
    return (RACINE / rel).read_text(encoding="utf-8")


def test_site_boucle_locale_sur_le_port_du_backend():
    c = lire("nginx/acme-challenge.conf")
    assert "listen 127.0.0.1:8880;" in c and "root /usr/share/secubox/www;" in c
    assert "location ^~ /.well-known/acme-challenge/" in c
    assert "acme_port=8880" in lire("sbin/haproxyctl")


def test_postinst_valide_avant_rechargement_et_retire_si_refus():
    p = lire("debian/postinst")
    corps = p[p.index("acme_challenge_nginx() {"):p.index('case "$1" in')]
    assert corps.index("nginx -t") < corps.index("systemctl reload nginx")
    assert 'rm -f "$actif"' in corps.split("else", 1)[1]
    assert "8880" in corps                              # un site existant sur :8880 est respecté
    assert "    acme_challenge_nginx\n" in p
    assert "nginx-acme-challenge.conf" in lire("debian/rules")
