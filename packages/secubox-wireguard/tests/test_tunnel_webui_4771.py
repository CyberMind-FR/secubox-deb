# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4771 : création de tunnels depuis la webui — arguments hostiles refusés avant toute écriture, garde des routes."""
import os
import re
import stat
import subprocess
from pathlib import Path

import pytest

P = Path(__file__).resolve().parents[1]
CTL = P / "sbin" / "wgctl"
API = (P / "api" / "main.py").read_text()
PUB = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/abcde="


def _exe(p: Path, corps: str):
    p.write_text("#!/usr/bin/env bash\n" + corps)
    p.chmod(p.stat().st_mode | stat.S_IEXEC)


@pytest.fixture
def env(tmp_path):
    b = tmp_path / "bin"
    b.mkdir()
    for outil in ("wg", "wg-quick", "nft", "systemctl", "ip", "ss"):
        _exe(b / outil, f'echo "$0 $*" >> "{tmp_path}/lances.txt"; exit 1\n')
    return dict(os.environ, PATH=f"{b}:{os.environ['PATH']}"), tmp_path


def _ctl(env, *args):
    return subprocess.run(["bash", str(CTL), *args], env=env, capture_output=True, text=True, timeout=30)


BON = ["--adresse", "10.70.0.1/24", "--port", "51840", "--pair-cle", PUB]


@pytest.mark.parametrize("args", [
    ["tunnel", "creer", "wg-mesh", *BON],                                   # nom réservé
    ["tunnel", "creer", "wg-clients", *BON],
    ["tunnel", "creer", "../etc/x", *BON],
    ["tunnel", "creer", "wg-Majuscule", *BON],
    ["tunnel", "creer", "wg-un-nom-bien-trop-long", *BON],
    ["tunnel", "creer", "wg-a", "--adresse", "10.70.0.1", "--port", "51840", "--pair-cle", PUB],
    ["tunnel", "creer", "wg-a", "--adresse", "300.1.1.1/24", "--port", "51840", "--pair-cle", PUB],
    ["tunnel", "creer", "wg-a", "--adresse", "10.70.0.1/24", "--port", "22", "--pair-cle", PUB],
    ["tunnel", "creer", "wg-a", "--adresse", "10.70.0.1/24", "--port", "51820", "--pair-cle", PUB],
    ["tunnel", "creer", "wg-a", "--adresse", "10.70.0.1/24", "--port", "51840", "--pair-cle", "pas-une-cle"],
    ["tunnel", "creer", "wg-a", *BON, "--pair-point", "a b:1"],
    ["tunnel", "creer", "wg-a", *BON, "--pair-reseaux", "0.0.0.0/0;id"],
    ["tunnel", "creer", "wg-a", *BON, "--maintien", "999"],
    ["tunnel", "creer", "wg-a", *BON, "--inconnu", "x"],
    ["tunnel", "supprimer", "wg-mesh"],
    ["tunnel", "supprimer", "../x"],
    ["acces", "creer", "--port", "22"],
    ["acces", "creer", "--endpoint", "a;b:1"],
])
def test_arguments_hostiles_refuses_sans_rien_lancer(env, args):
    e, tmp = env
    r = _ctl(e, *args)
    assert r.returncode == 64, (args, r.returncode, r.stdout + r.stderr)
    assert not (tmp / "lances.txt").exists(), (tmp / "lances.txt").read_text()   # ni wg, ni nft, ni systemctl


def test_suppression_reservee_aux_tunnels_marques():
    s = CTL.read_text()
    assert 'MARQUE_TUNNEL="# secubox-wireguard:tunnel #4771"' in s
    assert '[ "$(head -1 "$conf")" = "$MARQUE_TUNNEL" ]' in s
    assert 'echo "$MARQUE_TUNNEL"' in s


def test_port_ouvert_par_drop_in_et_regle_commentee_puis_referme():
    s = CTL.read_text()
    assert 'CONFIANCE_DIR="/etc/secubox/hardening/nft-input-trust.d"' in s
    assert 'nft -c -f -' in s and 'add rule inet filter input $regle' in s
    assert 'nft delete rule inet filter input handle "$h"' in s
    assert "_auditer tunnel-creer" in s and "_auditer tunnel-supprimer" in s and "_auditer acces-creer" in s


def test_routes_gardees_par_administrateur():
    for route in ('@app.post("/acces")', '@app.post("/tunnel")', '@app.delete("/tunnel/{nom}")'):
        i = API.index(route)
        assert "Depends(require_jwt)" in API[i:i + 300], route


def test_cle_privee_jamais_renvoyee_et_json_par_jq():
    s = CTL.read_text()
    bloc = s[s.index("cmd_tunnel_creer()"):s.index("cmd_tunnel_supprimer()")]
    sortie = bloc[bloc.index("jq -nc --arg i"):]
    assert "wg pubkey" in sortie and "cle_publique: $k" in sortie and "PrivateKey" not in sortie
    assert "printf '{" not in s[s.index("# === Tunnels créés depuis la webui"):s.index("# === Help ===")]


def test_relance_confinee_et_verrou():
    s = CTL.read_text()
    assert "-p ProtectSystem=strict" in s and "ProtectSystem=no" not in s
    assert "flock -x -w 30 9" in s
    for f in ("cmd_acces_creer", "cmd_tunnel_creer", "cmd_tunnel_supprimer"):
        bloc = s[s.index(f + "()"):]
        assert bloc.index("_hors_bac_a_sable") < bloc.index("_verrou") < bloc.index("check_wg" if f != "cmd_tunnel_supprimer" else "conf=")


def _publier(tmp_path, confs):
    """#4773 : exécute la vraie fonction `_publier_ports` de wgctl sur une arborescence de test."""
    src = CTL.read_text()
    fonction = re.search(r"^_publier_ports\(\) \{.*?^\}", src, re.S | re.M).group(0)
    marque = re.search(r'^MARQUE_TUNNEL="([^"]+)"', src, re.M).group(1)
    wg = tmp_path / "wg"
    wg.mkdir(exist_ok=True)
    for nom, corps in confs.items():
        (wg / nom).write_text(corps.replace("MARQUE", marque))
    b = tmp_path / "bin2"
    b.mkdir(exist_ok=True)
    _exe(b / "systemctl", f'echo "systemctl $*" >> "{tmp_path}/lances.txt"; exit 0\n')
    script = (f'WG_CONFIG_DIR="{wg}"; SERVEUR_CONF="{wg}/wg-clients.conf"; MARQUE_TUNNEL="{marque}"; '
              f'PORTS_PUBLICS="{tmp_path}/wireguard-ports.json"\n{fonction}\n_publier_ports')
    r = subprocess.run(["bash", "-c", script], env=dict(os.environ, PATH=f"{b}:{os.environ['PATH']}"),
                       capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    return tmp_path / "wireguard-ports.json"


def test_publication_des_ports_seulement_tunnels_marques(tmp_path):
    import json
    f = _publier(tmp_path, {"wg-clients.conf": "[Interface]\nListenPort = 51820\n",
                            "wg-site.conf": "MARQUE\n[Interface]\nListenPort = 51841\n",
                            "wg-mesh.conf": "[Interface]\nListenPort = 51850\n"})          # non marqué : jamais publié
    assert json.loads(f.read_text()) == {"ports": [51820, 51841]}
    assert stat.S_IMODE(f.stat().st_mode) == 0o644 and not f.is_symlink()
    assert "start --no-block secubox-freebox-maillage.service" in (tmp_path / "lances.txt").read_text()
    assert "PrivateKey" not in f.read_text()


def test_publication_vide_apres_suppression(tmp_path):
    import json
    assert json.loads(_publier(tmp_path, {}).read_text()) == {"ports": []}
