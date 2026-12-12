# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4681 : protection (mode actif) par défaut, bascule depuis la page, audit du mode en JSON valide."""
import json
import os
import re
import subprocess
from pathlib import Path

RACINE = Path(__file__).resolve().parents[1]
CTL = (RACINE / "sbin/secubox-sas-telnetctl").read_text()


def test_defaut_actif():
    assert re.search(r'(?m)^mode = "actif"$', (RACINE / "conf/sas-telnet.toml").read_text())
    assert "Mode: ModeActif," in (RACINE / "internal/conf/conf.go").read_text()
    assert "aucun ban nouveau" not in (RACINE / "conf/sas-telnet.toml").read_text()


def test_geste_protection_enumere():
    assert '"ssh", "protection")' in CTL
    assert "on) _changer mode '\"actif\"' ;;" in CTL and "off) _changer mode '\"observation\"' ;;" in CTL
    # Jamais depuis banzaï ou l'arrêt : la page ne relance pas le conteneur.
    assert "banzai|arret) echo \"refusé" in CTL
    # Quitter banzaï revient en protection.
    assert "_changer mode '\"actif\"' && _relancer_sas" in CTL


def test_audit_mode_json_valide(tmp_path):
    fonction = CTL[CTL.index("_audit() {"):CTL.index("\n}\n", CTL.index("_audit() {")) + 3]
    journal = tmp_path / "audit.log"
    script = f'AUDIT_LOG={journal}\n{fonction}\n_audit mode applique \'"actif"\'\n'
    subprocess.run(["bash", "-c", script], check=True, env={**os.environ, "LC_ALL": "C.UTF-8"})
    ligne = json.loads(journal.read_text())
    assert ligne["valeur"] == "actif" and ligne["action"] == "mode"


def test_route_protection_sans_preuve():
    src = (RACINE / "api/main.py").read_text()
    assert '@app.post("/protection")' in src
    assert '_geste(request, "protection", utilisateur, preuve_requise=False)' in src
    bloc = src[src.index('@app.post("/protection")'):src.index('@app.post("/collecte")')]
    assert "Depends(require_jwt)" in bloc


# --- Comportement (relecture #4681) -------------------------------------------------------------------------------
from test_api_4398 import env, gestes  # noqa: E402,F401  (fixtures partagées)

from api import main  # noqa: E402
from secubox_core.auth import require_jwt  # noqa: E402


def test_api_protection_gardes(env, gestes, monkeypatch):  # noqa: F811
    import secubox_core.auth as auth
    monkeypatch.setattr(auth, "mode_tableau_de_bord_actif", lambda: False)
    assert env.post("/protection", json={"actif": True}, headers={"X-SBX-Geste": "1"}).status_code in (401, 403)
    main.app.dependency_overrides[require_jwt] = lambda: {"sub": "admin"}
    assert env.post("/protection", json={"actif": True}).status_code == 403
    assert env.post("/protection", json={"actif": "oui"}, headers={"X-SBX-Geste": "1"}).status_code == 422
    assert not (gestes / "demande.json").exists()


def test_api_protection_sans_preuve_deposee(env, gestes, tmp_path):  # noqa: F811
    """Activer la protection n'exige pas la preuve d'isolement (n'ouvre rien) : la demande part au ctl."""
    import threading
    import time
    main.app.dependency_overrides[require_jwt] = lambda: {"sub": "admin"}
    (tmp_path / "preuve.json").unlink()
    vu = {}

    def root():
        for _ in range(50):
            d = gestes / "demande.json"
            if d.exists():
                vu.update(json.loads(d.read_text()))
                (gestes / f"resultat-{vu['id']}.json").write_text(json.dumps({"ok": True, "motif": ""}))
                return
            time.sleep(0.05)
    th = threading.Thread(target=root)
    th.start()
    r = env.post("/protection", json={"actif": True}, headers={"X-SBX-Geste": "1"})
    th.join()
    assert r.status_code == 200 and vu["cle"] == "protection" and vu["valeur"] == "on"


def _ctl_protection(tmp_path, mode, valeur):
    """Exécute la branche protection de _bascule sur un faux CONF (_changer simulé : sed seul, sans root)."""
    conf = tmp_path / "sas.toml"
    conf.write_text(f'mode = "{mode}"\nredirection_wan = true\n')
    debut = CTL.index("_mode_courant() {")
    mc = CTL[debut:CTL.index("\n", debut)]
    b = CTL.index("    if [[ $1 == protection ]]; then")
    bloc = CTL[b:CTL.index("\n    fi\n", b) + 8]
    script = (f'CONF={conf}\n{mc}\n'
              '_changer() { sed -i "s|^$1[[:space:]]*=.*|$1 = $2|" "$CONF"; }\n'
              f'f() {{\n{bloc}\n}}\nf protection {valeur}\n')
    rc = subprocess.run(["bash", "-c", script], capture_output=True).returncode
    return rc, conf.read_text()


def test_ctl_protection_bascule(tmp_path):
    rc, t = _ctl_protection(tmp_path, "observation", "on")
    assert rc == 0 and 'mode = "actif"' in t and "redirection_wan = true" in t
    rc, t = _ctl_protection(tmp_path, "actif", "off")
    assert rc == 0 and 'mode = "observation"' in t


def test_ctl_protection_refusee_en_banzai_et_arret(tmp_path):
    for mode in ("banzai", "arret"):
        rc, t = _ctl_protection(tmp_path, mode, "on")
        assert rc == 3 and f'mode = "{mode}"' in t
