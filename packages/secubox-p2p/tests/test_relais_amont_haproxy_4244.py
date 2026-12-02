# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4244 — `amont` / `retirer-amont` régénèrent HAProxy (liste des hôtes amont exclus de l'administration par IP),
puis rechargent sbxwaf. Échec de génération = routes et amonts TLS remis à leur état d'avant, aucune trace d'amont
posé : sbxwaf ne sert jamais un hôte que HAProxy enverrait encore à l'administration."""
import json

from .test_relais_amont_tls_4239 import _audit
from .test_relais_exclusion_pilotage_3126 import IP5, Relais, _script


def _appels(rl):
    return rl.journal.read_text().splitlines() if rl.journal.exists() else []


def test_amont_regenere_haproxy_puis_recharge_sbxwaf(tmp_path):
    rl = Relais(tmp_path)
    assert rl.lancer("amont", "82.65.224.119", IP5, "16443", "--tls", "--certificat-non-verifie").returncode == 0
    a = _appels(rl)
    i_gen = a.index("haproxyctl generate")
    assert a[i_gen + 1] == "haproxyctl reload"
    assert "systemctl reload secubox-waf-ng" in a[i_gen:]
    assert not (rl.routes.parent / "haproxy-routes.json.avant-amont").exists()
    assert rl.lancer("retirer-amont", "82.65.224.119").returncode == 0
    assert "haproxyctl generate --allow-shrink" in _appels(rl)


def test_echec_haproxy_retablit_routes_et_amonts(tmp_path):
    rl = Relais(tmp_path)
    tls = rl.routes.parent / "amonts-tls.json"
    tls.write_text(json.dumps({"autre.example": {"verifier": True}}))
    avant_routes, avant_tls = rl.routes.read_text(), tls.read_text()
    _script(rl.bin / "haproxyctl", f'echo "haproxyctl $*" >> {rl.journal}\n[ "$1" = generate ] && exit 1\nexit 0\n')
    r = rl.lancer("amont", "82.65.224.119", IP5, "16443", "--tls", "--certificat-non-verifie")
    assert r.returncode != 0 and "HAProxy" in r.stderr
    assert rl.routes.read_text() == avant_routes and tls.read_text() == avant_tls
    assert not any(x.get("evenement") == "amont_pose" for x in _audit(rl))
    assert "systemctl reload secubox-waf-ng" not in _appels(rl)


def test_echec_sans_amonts_prealable_les_retire(tmp_path):
    rl = Relais(tmp_path)
    tls = rl.routes.parent / "amonts-tls.json"
    _script(rl.bin / "haproxyctl", "[ \"$1\" = generate ] && exit 1\nexit 0\n")
    assert rl.lancer("amont", "82.65.224.119", IP5, "16443", "--tls").returncode != 0
    assert "82.65.224.119" not in rl.table() and not tls.exists()
