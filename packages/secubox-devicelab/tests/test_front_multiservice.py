# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Front multi-service du sas : routage port → modèle, passerelle d'entrée, observation par port (ref #4650)."""
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

PKG = Path(__file__).resolve().parents[1]
SAS = PKG.parent / "secubox-sas-telnet"
sys.path.insert(0, str(PKG))

from devicelab import modeles  # noqa: E402

BASE = {"type": "camera", "socle": "lxc-firmware", "arch": "arm"}


def _m(nom, services, priorite=None):
    d = dict(BASE, nom=nom, services=services, image=f"/data/devicelab/images/{nom}/1/rootfs")
    if priorite is not None:
        d["priorite"] = priorite
    return modeles.verifier_modele(d)


def test_modele_pour_port_choisit_par_service():
    m = modeles.charger(PKG / "modeles.d")
    assert modeles.modele_pour_port(m, 554).nom == "camera-arm-openipc"
    assert modeles.modele_pour_port(m, 80).nom == "camera-arm-openipc"


def test_port_sans_entree_rend_none():
    m = modeles.charger(PKG / "modeles.d")
    assert modeles.modele_pour_port(m, 6379) is None
    assert modeles.modele_pour_port({}, 23) is None


def test_port_multi_modele_tranche_par_priorite():
    a, b, c = _m("a", [23], 5), _m("b", [23, 80], 9), _m("c", [23], 9)
    ms = {x.nom: x for x in (c, a, b)}
    assert modeles.modele_pour_port(ms, 23).nom == "b"  # plus haute priorité, égalité tranchée par le nom
    assert modeles.modele_pour_port(ms, 80).nom == "b"
    with pytest.raises(ValueError):
        _m("d", [23], 101)
    with pytest.raises(ValueError):
        _m("d", [23], True)


def _nft_c(fichier):
    if not shutil.which("nft") or not shutil.which("unshare"):
        pytest.skip("nft ou unshare absent : contrôle nft -c NON lancé")
    r = subprocess.run(["unshare", "-rn", "nft", "-c", "-f", str(fichier)], capture_output=True, text=True)
    if r.returncode != 0 and ("Operation not permitted" in r.stderr or "unshare" in r.stderr):
        pytest.skip(f"espace de noms utilisateur refusé : contrôle nft -c NON lancé ({r.stderr.strip()})")
    return r


def test_nft_entree_admet_seule_session_entrante(tmp_path):
    entree = (PKG / "nft/secubox-devicelab-entree.nft").read_text()
    regles = [ligne for ligne in entree.splitlines() if ligne.startswith(("insert", "add rule"))]
    assert len(regles) == 2
    vers = [r for r in regles if 'oifname "br-devlab"' in r]
    depuis = [r for r in regles if 'iifname "br-devlab"' in r]
    assert len(vers) == 1 and "ct status dnat ct direction original" in vers[0]
    # Depuis le pont : seulement des RÉPONSES ; aucune connexion neuve de l'émulateur.
    assert len(depuis) == 1 and "ct direction reply" in depuis[0] and "new" not in depuis[0]
    assert "policy" not in entree and "masquerade" not in entree and "snat" not in entree
    assert re.search(r"add set inet secubox_devicelab entree_emulateurs \{[^}]*\}", entree)
    assert "elements" not in entree  # livré vide
    # La politique du pont reste DROP dans la table de la tâche 3.
    assert "policy drop" in (PKG / "nft/secubox-devicelab.nft").read_text()
    f = tmp_path / "d.nft"
    base = (PKG / "nft/secubox-devicelab.nft").read_text().replace('"secubox-devicelab"', "0")
    f.write_text(base + entree)
    r = _nft_c(f)
    assert r.returncode == 0, r.stderr


def test_sas_redirection_devlab_additive_et_vide(tmp_path):
    t = (SAS / "nft/secubox-sas-telnet.nft").read_text()
    assert re.search(r"map ports_devlab \{\s*type inet_service : ipv4_addr \. inet_service\s*size 16\s*\}", t)
    regle = next(ligne for ligne in t.splitlines() if "@ports_devlab" in ligne and "dnat" in ligne)
    assert "tcp dport $PORTS_IOT tcp dport @ports_devlab" in regle  # appartenance AVANT vus4/compteur
    assert regle.index("@ports_devlab") < regle.index("add @vus4")
    assert "ip saddr != @bannis4" in regle
    f = tmp_path / "s.nft"
    f.write_text(re.sub(r'"secubox-sas-[a-z]+"', "0", t.replace("@WAN@", "eth0")))
    r = _nft_c(f)
    assert r.returncode == 0, r.stderr


def test_nouveau_port_demarre_en_observation():
    m = modeles.charger(PKG / "modeles.d")
    expo = modeles.charger_exposition(PKG / "conf/exposition.toml", m)
    assert expo, "au moins un port déclaré"
    assert all(p.direct is False for p in expo.values())
    assert not {22, 23} & set(expo)
    for port, p in expo.items():
        assert port in m[p.modele].services


@pytest.mark.parametrize("contenu", [
    '[ports.554]\nmodele = "camera-arm-openipc"\nservice = "rtsp"\ndirect = "oui"\n',
    '[ports.23]\nmodele = "camera-arm-openipc"\nservice = "telnet"\n',
    '[ports.80]\nmodele = "camera-arm-openipc"\nservice = "http"\n',  # HAProxy de gk2 : jamais capté
    '[ports.554]\nmodele = "inconnu"\nservice = "rtsp"\n',
    '[ports.8554]\nmodele = "camera-arm-openipc"\nservice = "rtsp"\n',  # port non déclaré par le modèle
    '[ports.554]\nmodele = "camera-arm-openipc"\nservice = "r tsp;"\n',
])
def test_exposition_refuse_invalide(tmp_path, contenu):
    f = tmp_path / "e.toml"
    f.write_text(contenu)
    with pytest.raises(ValueError):
        modeles.charger_exposition(f, modeles.charger(PKG / "modeles.d"))


def test_exposition_direct_absent_vaut_observation(tmp_path):
    f = tmp_path / "e.toml"
    f.write_text('[ports.554]\nmodele = "camera-arm-openipc"\nservice = "rtsp"\n')
    assert modeles.charger_exposition(f, modeles.charger(PKG / "modeles.d"))[554].direct is False


# --- Fix round 1 (revue I1, I2, M1, M4) ---

def _ports_iot_nft():
    t = (SAS / "nft/secubox-sas-telnet.nft").read_text()
    m = re.search(r"^define PORTS_IOT = \{ ([0-9, ]+) \}$", t, re.M)
    assert m, "constante PORTS_IOT absente du sas"
    return {int(p) for p in m[1].split(",")}


def test_liste_blanche_iot_identique_nft_et_python():
    assert _ports_iot_nft() == set(modeles.PORTS_FRONT_IOT) == {554, 7547}


def test_regle_exige_liste_blanche_et_map():
    t = (SAS / "nft/secubox-sas-telnet.nft").read_text()
    regle = next(ligne for ligne in t.splitlines() if "@ports_devlab" in ligne and "dnat" in ligne)
    assert "tcp dport $PORTS_IOT tcp dport @ports_devlab" in regle
    assert "!=" not in regle.split("fib daddr", 1)[1].split("dnat", 1)[0]  # plus de liste d'exclusion
    assert regle.index("$PORTS_IOT") < regle.index("add @vus4")


@pytest.mark.parametrize("port", [443, 25, 53, 80, 22, 23, 993, 8443])
def test_port_hors_iot_jamais_arme(tmp_path, port):
    assert port not in _ports_iot_nft()  # la règle nft ne peut pas le prendre
    f = tmp_path / "e.toml"
    f.write_text(f'[ports.{port}]\nmodele = "camera-arm-openipc"\nservice = "x"\n')
    with pytest.raises(ValueError):
        modeles.charger_exposition(f, modeles.charger(PKG / "modeles.d"))


def test_regles_existantes_du_sas_inchangees():
    """Additif prouvé : la 0.9.2 (e60b910ff) privée des seules lignes ajoutées est identique."""
    if not shutil.which("git"):
        pytest.skip("git absent")
    r = subprocess.run(["git", "show", "e60b910ff:packages/secubox-sas-telnet/nft/secubox-sas-telnet.nft"],
                       capture_output=True, text=True, cwd=SAS)
    if r.returncode != 0:
        pytest.skip("révision de référence introuvable")
    neuf = (SAS / "nft/secubox-sas-telnet.nft").read_text().splitlines()
    ancien = r.stdout.splitlines()
    retire = [ligne for ligne in ancien if ligne not in neuf]
    assert retire == []
    ajoute = [ligne for ligne in neuf if ligne not in ancien]
    assert all("devlab" in a or "PORTS_IOT" in a or "#" in a or a.strip() in ("}", "", "size 16", "type inet_service")
               or a.strip().startswith(("type inet_service :", "elements = {", "map ", "set "))
               for a in ajoute), ajoute


def _executer(presents):
    def f(argv):
        return 0 if argv[0] in presents else 1
    return f


@pytest.mark.parametrize("presents,ok", [
    ({"ip", "nft"}, True), ({"nft"}, False), ({"ip"}, False), (set(), False),
])
def test_garde_front_meme_boite(tmp_path, presents, ok):
    audit = tmp_path / "audit.log"
    assert modeles.garde_front_meme_boite(audit, executer=_executer(presents)) is ok
    if ok:
        assert not audit.exists()
    else:
        ligne = audit.read_text()
        assert '"event":"devicelab_refus"' in ligne and '"raison":"front_hors_boite"' in ligne


def test_garde_front_verifie_pont_et_table(tmp_path):
    vus = []
    modeles.garde_front_meme_boite(tmp_path / "a", executer=lambda a: vus.append(a) or 0)
    assert ["ip", "link", "show", "dev", "br-devlab"] in vus
    assert ["nft", "list", "table", "inet", "secubox_devicelab"] in vus
