# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4722 lot 3a — secubox-clamav en mode maillage (gk6) : conf, nftables, base SBX signée, garde mémoire."""
import base64
import hashlib
import importlib.util
import json
import types
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

PKG = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("maillage_t", PKG / "lib" / "maillage.py")
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


def R(rc=0, out=b""):
    return types.SimpleNamespace(returncode=rc, stdout=out, stderr=b"")


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(M, "AUDIT_LOG", str(tmp_path / "audit.log"))
    monkeypatch.setattr(M, "NFT_FICHIER", str(tmp_path / "nft" / "c.nft"))
    monkeypatch.setattr(M, "SERIE_FICHIER", str(tmp_path / "serie-max"))
    (tmp_path / "net").mkdir()
    monkeypatch.setattr(M, "SYS_NET", str(tmp_path / "net"))
    return tmp_path


def conf(tmp_path, extra=""):
    p = tmp_path / "clamav.toml"
    p.write_text('mode = "maillage"\n[maillage]\n' + extra)
    return M.lire_conf(str(p))


def audits(env):
    p = env / "audit.log"
    return [json.loads(x)["action"] for x in p.read_text().splitlines()] if p.exists() else []


# ─── Conf et réseau ───────────────────────────────────────────────────────────
def test_conf_defauts_et_adresses(env):
    c = conf(env)
    assert c["ip_pont"] == "10.103.0.1" and c["ip_lxc"] == "10.103.0.2" and c["rss_max_mo"] == 1400


@pytest.mark.parametrize("extra", ['pont = "br-banc"\n', 'pont = "br-lxc"\n', 'pont = "br-devlab"\n',
                                   'reseau = "8.8.8.0/24"\n', 'client = "pas-une-ip"\n',
                                   'source_sbx = "http://198.51.100.7:8799/x"\n', 'rss_max_mo = 50\n'])
def test_conf_refuse(env, extra):
    with pytest.raises(ValueError):
        conf(env, extra)


def test_nft_une_seule_source_et_drop_par_defaut(env):
    r = M.regles_nft(conf(env))
    assert 'iifname "wg-mesh" ip saddr 10.10.0.1 ip daddr 10.10.0.11 tcp dport 3310 dnat ip to 10.103.0.2:3310' in r
    assert r.count("dnat ip to") == 1
    assert 'iifname { "br-banc", "br-devlab" } oifname "br-clamav" counter drop' in r
    lignes = [x.strip() for x in r.splitlines()]
    fwd = lignes[lignes.index("chain forward {"):]
    # l'acceptation vers le pont exige le client ET le DNAT ; puis tout le reste vers le pont est jeté
    i_ok = next(i for i, x in enumerate(fwd) if x.startswith('oifname "br-clamav" iifname "wg-mesh" ip saddr 10.10.0.1'))
    i_drop = next(i for i, x in enumerate(fwd) if x.startswith('oifname "br-clamav" counter drop'))
    assert i_ok < i_drop and "ct status dnat accept" in fwd[i_ok]
    assert 'iifname "br-clamav" counter drop comment "le LXC clamav ne parle pas a l hote"' in r
    assert "192.168.0.0/16" in r and " 0.0.0.0" not in r
    assert r.startswith("# Généré") and "delete table inet secubox_clamav" in r


def test_reseau_nft_refuse_rien_charge(env):
    appels = []

    def run(cmd, **k):
        appels.append(cmd)
        return R(1) if cmd[:2] == ["nft", "-c"] else R(0)
    with pytest.raises(RuntimeError):
        M.reseau(conf(env), run)
    assert ["nft", "-f", M.NFT_FICHIER] not in appels
    assert "clamav_reseau_refuse" in audits(env)


# ─── Base SBX ─────────────────────────────────────────────────────────────────
def paquet(cle, serie, lignes=None, fichiers=None, emis=None):
    canari = f"{hashlib.sha256(M.CANARI).hexdigest()}:{len(M.CANARI)}:Sbx.Canari-s{serie}"
    f = fichiers or {"sbx.hsb": "\n".join([canari] + (lignes or [])) + "\n"}
    charge = json.dumps({"version": 1, "serie": serie, "emis": emis or M.maintenant(), "empreinte": "e", "fichiers": f}).encode()
    return json.dumps({"charge": base64.b64encode(charge).decode(),
                       "signature": base64.b64encode(cle.sign(charge)).decode()}).encode()


@pytest.fixture
def cles(env):
    k = Ed25519PrivateKey.generate()
    pub = k.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    (env / "pub.pem").write_bytes(pub)
    return k, pub


def test_signature_falsifiee_refusee(cles):
    k, pub = cles
    autre = Ed25519PrivateKey.generate()
    with pytest.raises(ValueError, match="signature"):
        M.verifier_paquet(paquet(autre, 5), pub)
    with pytest.raises(ValueError):
        M.verifier_paquet(paquet(k, 5, fichiers={"../../etc/x": "a", "sbx.hsb": ""}), pub)
    with pytest.raises(ValueError):
        M.verifier_paquet(paquet(k, 5, lignes=["pas une signature"]), pub)
    assert M.verifier_paquet(paquet(k, 5), pub)["serie"] == 5


class Lxc:
    def __init__(self, essai_ok=True, charge=True):
        self.appels, self.essai_ok, self.charge, self.serie = [], essai_ok, charge, None

    def __call__(self, *cmd, entree=None, timeout=60):
        self.appels.append(cmd)
        if cmd[0] == "sh" and cmd[2] == M.S_ESSAI:
            return R(0, b"/tmp/x: Sbx.Canari-s%d.UNOFFICIAL FOUND\n" % self.attendue if self.essai_ok else b"")
        return R()

    def scripts(self):
        return [c[2] for c in self.appels if c[0] == "sh"]


def client_faux(lxc):
    def client(hote, port, cmd, flux=None, delai=10.0):
        if cmd == b"zRELOAD\0" and lxc.charge and M.S_BASCULER in lxc.scripts() and M.S_RESTAURER not in lxc.scripts():
            lxc.serie = lxc.attendue
        if cmd == b"zINSTREAM\0":
            return f"stream: Sbx.Canari-s{lxc.serie}.UNOFFICIAL FOUND" if lxc.serie else "stream: OK"
        return "PONG"
    return client


def tirer(env, cles, serie, lxc, etat=None, emis=None):
    k, _ = cles
    lxc.attendue = serie
    c = {**conf(env), "cle_publique": str(env / "pub.pem")}
    return M.tirer_sbx(c, etat or {}, lxc, client=client_faux(lxc), charger=lambda u: paquet(k, serie, emis=emis),
                       attendre=lambda s: None)


def test_tirer_essai_bascule_reload_canari(env, cles):
    lxc = Lxc()
    r = tirer(env, cles, 100, lxc)
    sc = lxc.scripts()
    assert r["serie"] == 100 and sc.index(M.S_ESSAI) < sc.index(M.S_BASCULER)
    assert sc[-1] == M.S_NETTOYER and M.S_RESTAURER not in sc
    assert "clamav_sbx_pose" in audits(env)


def test_serie_ancienne_refusee(env, cles):
    with pytest.raises(ValueError, match="ancienne"):
        tirer(env, cles, 50, Lxc(), etat={"sbx": {"serie": 100}})
    assert "clamav_sbx_refuse" in audits(env)


def test_essai_rate_rien_ne_bascule_essai_nettoye(env, cles):
    lxc = Lxc(essai_ok=False)
    with pytest.raises(RuntimeError):
        tirer(env, cles, 100, lxc)
    sc = lxc.scripts()
    assert M.S_BASCULER not in sc and sc[-1] == M.S_NETTOYER


def test_clamd_ne_charge_pas_retour_arriere_audite(env, cles):
    lxc = Lxc(charge=False)
    with pytest.raises(RuntimeError):
        tirer(env, cles, 100, lxc)
    assert M.S_RESTAURER in lxc.scripts() and lxc.scripts()[-1] == M.S_NETTOYER
    assert "clamav_sbx_retour_arriere" in audits(env)


def test_garde_memoire(env):
    c = conf(env)
    lxc = types.SimpleNamespace()
    appels = []

    def att(*cmd, entree=None, timeout=60):
        appels.append(cmd)
        return R(0, str(1600 * 1024).encode()) if cmd[0] == "sh" else R()
    g = M.garde(c, att)
    assert g["garde"] == "depasse" and ("systemctl", "stop", "clamav-daemon") in appels
    assert "clamav_garde_memoire" in audits(env)
    del lxc

    def att_ok(*cmd, entree=None, timeout=60):
        return R(0, str(900 * 1024).encode())
    assert M.garde(c, att_ok)["garde"] == "ok"


# ─── Re-revue : mode, pont, ordre réseau, fraîcheur, série, WireGuard, empaquetage ─────
def test_mode_effectif(env):
    p = env / "c.toml"
    p.write_text("mode = 'maillage'\n[maillage]\n")
    assert M.mode_effectif(str(p))["mode"] == "maillage"
    p.write_text("mode = [cassé\n")
    with pytest.raises(ValueError, match="rien"):
        M.mode_effectif(str(p))
    assert M.mode_effectif(str(env / "absent.toml"))["mode"] == "local"
    (env / "net" / "br-banc").mkdir()
    with pytest.raises(ValueError, match="banc"):
        M.mode_effectif(str(env / "absent.toml"))


def test_pont_autres_ports_refuse(env):
    c = conf(env)
    brif = env / "net" / c["pont"] / "brif"
    brif.mkdir(parents=True)
    (brif / M.VETH).mkdir()
    M.verifier_pont(c)
    (brif / "veth-intrus").mkdir()
    with pytest.raises(RuntimeError):
        M.verifier_pont(c)
    assert "clamav_pont_refuse" in audits(env)


def test_reseau_nft_avant_pont_leve(env):
    appels = []

    def run(cmd, **k):
        appels.append(cmd)
        return R(1) if cmd[:2] == ["ip", "link"] and cmd[2] == "show" else R(0)
    M.reseau(conf(env), run)
    i_nft = appels.index(["nft", "-f", M.NFT_FICHIER])
    i_up = next(i for i, x in enumerate(appels) if x[:3] == ["ip", "link", "set"] and x[-1] == "up")
    assert i_nft < i_up


def test_reseau_nft_f_echec_pont_baisse(env):
    appels = []

    def run(cmd, **k):
        appels.append(cmd)
        return R(1) if cmd[:2] == ["nft", "-f"] else R(0)
    with pytest.raises(RuntimeError):
        M.reseau(conf(env), run)
    assert not any(x[-1:] == ["up"] for x in appels)
    assert any(x[:3] == ["ip", "link", "set"] and x[-1] == "down" for x in appels)


def test_paquet_perime_refuse(env, cles):
    with pytest.raises(ValueError, match="refusé"):
        tirer(env, cles, 100, Lxc(), emis="2020-01-01T00:00:00Z")
    assert "clamav_sbx_refuse" in audits(env)


def test_serie_max_fichier_anti_rejeu(env, cles):
    tirer(env, cles, 100, Lxc())
    assert M.lire_serie_max() == 100
    with pytest.raises(ValueError, match="ancienne"):
        tirer(env, cles, 90, Lxc(), etat={})       # état perdu : le fichier de série tient


def test_avertissement_wg(env):
    c = conf(env)

    def wg(sortie):
        return lambda cmd, **k: types.SimpleNamespace(returncode=0, stdout=sortie)
    assert M.avertissement_wg(c, wg("clePair\t10.10.0.0/24\n"))
    assert M.avertissement_wg(c, wg("clePair\t10.10.0.1/32\n")) is None


def test_empaquetage_re_revue():
    post = (PKG / "debian" / "postinst").read_text()
    assert "clamavctl mode" in post and "grep " not in post.replace("un grep)", "")
    res = (PKG / "systemd" / "secubox-clamav-reseau.service").read_text()
    assert "PartOf=nftables.service" in res and "After=network.target nftables.service" in res
    sbx = (PKG / "systemd" / "secubox-clamav-sbx.service").read_text()
    for x in ("ProtectSystem=strict", "CapabilityBoundingSet=", "RestrictAddressFamilies=", "MemoryMax="):
        assert x in sbx
    lxc = (PKG / "lxc" / "install-lxc.sh").read_text()
    assert "lxc.net.0" in lxc
