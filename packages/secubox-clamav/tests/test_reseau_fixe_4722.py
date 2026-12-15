# SPDX-License-Identifier: LicenseRef-CMSD-1.0
"""#4722 : le DHCP du modèle trixie ne doit pas effacer l'adresse fixe du LXC clamav."""
from pathlib import Path

SCRIPT = (Path(__file__).resolve().parents[1] / "lxc" / "install-lxc.sh").read_text()


def test_dhcp_du_modele_retire_avant_le_premier_demarrage():
    i = SCRIPT.index('reseau_fixe "$LXC_PATH/$LXC_NAME/rootfs"')
    assert i < SCRIPT.index('lxc-start -n "$LXC_NAME" -P "$LXC_PATH" -d')
    assert 'rm -f "$1/etc/systemd/network/eth0.network"' in SCRIPT


def test_conteneur_existant_repare_puis_redemarre():
    j = SCRIPT.index('if [ -f "$LXC_PATH/$LXC_NAME/rootfs/etc/systemd/network/eth0.network" ]')
    assert SCRIPT.index("reseau_fixe", j) < SCRIPT.index("lxc-stop", j)


def test_lien_symbolique_refuse(tmp_path):
    import subprocess
    fonction = SCRIPT[SCRIPT.index("reseau_fixe() {"):]
    fonction = fonction[:fonction.index("\n}\n") + 3]
    hote = tmp_path / "hote"; (hote).mkdir()
    cible = hote / "eth0.network"; cible.write_text("x")
    rootfs = tmp_path / "rootfs"; (rootfs / "etc" / "systemd").mkdir(parents=True)
    (rootfs / "etc" / "systemd" / "network").symlink_to(hote)
    r = subprocess.run(["sh", "-c", 'log() { :; }\n' + fonction + 'reseau_fixe "$1"', "sh", str(rootfs)])
    assert r.returncode == 1 and cible.exists()


def test_clamscan_installe_pour_l_essai_sbx():
    assert "clamav clamav-daemon clamav-freshclam" in SCRIPT
    assert "command -v clamscan >/dev/null || " in SCRIPT
