# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""#4591 — pièges DNS : validation, rendus Unbound/nft déterministes, adresses, double tampon, registre, enregistreur TCP,
routes de l'API et durcissement des unités. Rien n'appelle Unbound, nft ni journalctl pour de vrai."""
import asyncio
import importlib.machinery
import importlib.util
import io
import json
import tomllib
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from secubox_core import auth

from api import main, pieges as P

PKG = Path(__file__).resolve().parents[1]
DEFAUT = PKG / "conf" / "dns-pieges.toml"


def _charger(nom: str, chemin: Path):
    loader = importlib.machinery.SourceFileLoader(nom, str(chemin))
    spec = importlib.util.spec_from_loader(nom, loader)
    m = importlib.util.module_from_spec(spec)
    loader.exec_module(m)
    return m


def cfg_defaut():
    return P.valider(tomllib.loads(DEFAUT.read_text(encoding="utf-8")))


# ── configuration ────────────────────────────────────────────────────────────────────────────────────────────────

def test_configuration_par_defaut_ipv4update_port_38():
    c = cfg_defaut()
    assert [(p["domaine"], p["ports"]) for p in c["pieges"]] == [("ipv4update.st", [38])]
    assert "#4574" in c["pieges"][0]["source"]
    assert P.rendre_toml(c) == DEFAUT.read_text(encoding="utf-8")            # le rendu de l'API est stable


@pytest.mark.parametrize("piege,motif", [
    ({"domaine": "ipv4update.st", "ports": [443]}, "réservé"),
    ({"domaine": "ipv4update.st", "ports": [22]}, "réservé"),
    ({"domaine": "ipv4update.st", "ports": [0]}, "port invalide"),
    ({"domaine": "ipv4update.st", "ports": []}, "ports"),
    ({"domaine": "ipv4update.st", "ports": [True]}, "port invalide"),
    ({"domaine": "gk2.secubox.in", "ports": [38]}, "protégé"),
    ({"domaine": "in", "ports": [38]}, "invalide"),
    ({"domaine": "st", "ports": [38]}, "invalide"),
    ({"domaine": "a b.st", "ports": [38]}, "invalide"),
    ({"domaine": "x.st\nlocal-zone: \".\" static", "ports": [38]}, "invalide"),
    ({"domaine": "ipv4update.st", "ports": [38], "source": "a\nb"}, "contrôle"),
    ({"domaine": "ipv4update.st", "ports": [38], "inconnu": 1}, "clé inconnue"),
])
def test_validation_refuse(piege, motif):
    with pytest.raises(P.ErreurPiege, match=motif):
        P.valider({"piege": [piege]})


def test_doublon_et_imbrication_refuses():
    with pytest.raises(P.ErreurPiege, match="double"):
        P.valider({"piege": [{"domaine": "a.st", "ports": [38]}, {"domaine": "A.st.", "ports": [39]}]})
    with pytest.raises(P.ErreurPiege, match="couvert"):
        P.valider({"piege": [{"domaine": "a.st", "ports": [38]}, {"domaine": "x.a.st", "ports": [39]}]})


def test_lecture_refuse_lien_et_trop_grand(tmp_path):
    cible = tmp_path / "vrai.toml"
    cible.write_text(DEFAUT.read_text(encoding="utf-8"))
    lien = tmp_path / "lien.toml"
    lien.symlink_to(cible)
    with pytest.raises(P.ErreurPiege):
        P.lire_config(lien)
    gros = tmp_path / "gros.toml"
    gros.write_text("#" * (P.MAX_CONFIG + 10))
    with pytest.raises(P.ErreurPiege, match="trop grande"):
        P.lire_config(gros)
    assert P.lire_config(tmp_path / "absent.toml")["pieges"] == []


def test_double_tampon_et_retour_arriere(tmp_path):
    f = tmp_path / "dns-pieges.toml"
    P.ecrire_config(cfg_defaut(), f)
    c = P.lire_config(f)
    c["pieges"].append(P.valider_piege({"domaine": "c2.exemple.test", "ports": [4444]}))
    P.ecrire_config(c, f)
    assert len(P.lire_config(f)["pieges"]) == 2
    assert len(P.lire_config(f.with_name(f.name + ".precedent"))["pieges"]) == 1
    P.retablir_config(f)
    assert [p["domaine"] for p in P.lire_config(f)["pieges"]] == ["ipv4update.st"]
    assert not list(tmp_path.glob(".dns-pieges.toml.*"))                       # aucun fichier temporaire laissé


# ── rendus ──────────────────────────────────────────────────────────────────────────────────────────────────────

def test_rendu_unbound_redirect_deterministe_sans_aaaa():
    c = cfg_defaut()
    t = P.rendre_unbound(c, "192.168.1.200", None)
    assert t == P.rendre_unbound(c, "192.168.1.200", None)
    assert '    local-zone: "ipv4update.st." redirect\n' in t
    assert '    local-data: "ipv4update.st. 60 IN A 192.168.1.200"\n' in t
    assert "AAAA" not in t                                                     # sans IPv6 LAN : réponse vide (NODATA)
    assert "log-local-actions: yes" in t
    assert "unbound-control" not in t


def test_rendu_unbound_aaaa_ula_seulement_et_jamais_publique():
    c = cfg_defaut()
    assert 'IN AAAA fd12:3456::1"' in P.rendre_unbound(c, "192.168.1.200", "fd12:3456::1")
    with pytest.raises(P.ErreurPiege):
        P.rendre_unbound(c, "203.0.113.5", None)
    with pytest.raises(P.ErreurPiege):
        P.rendre_unbound(c, "192.168.1.200", "2001:db8::1")


def test_rendu_nft_ferme_tout_sauf_lan_et_maillage():
    t = P.rendre_nft(cfg_defaut(), "fd12:3456::/64")
    assert t.splitlines()[2:4] == ["table inet secubox_pieges_dns", "delete table inet secubox_pieges_dns"]
    assert "tcp dport { 38 } ip saddr != { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } drop" in t
    assert "ip6 saddr != { fc00::/7, fd12:3456::/64, fe80::/10 } drop" in t
    assert "accept" not in t.replace("policy accept", "")                    # la table ne fait que fermer
    assert "flush ruleset" not in t


def test_choix_des_adresses():
    itfs = [
        {"ifname": "lo", "addr_info": [{"family": "inet", "local": "127.0.0.1", "prefixlen": 8}]},
        {"ifname": "wg-mesh", "addr_info": [{"family": "inet", "local": "10.10.0.1", "prefixlen": 24}]},
        {"ifname": "eth2", "addr_info": [
            {"family": "inet", "local": "192.168.1.200", "prefixlen": 24},
            {"family": "inet6", "local": "2001:db8::200", "prefixlen": 64, "scope": "global"},
            {"family": "inet6", "local": "fd12:3456::200", "prefixlen": 64, "scope": "global"},
            {"family": "inet6", "local": "fe80::1", "prefixlen": 64, "scope": "link"}]},
        {"ifname": "eth0", "addr_info": [{"family": "inet", "local": "203.0.113.9", "prefixlen": 24}]},
    ]
    assert P.choisir_adresses(itfs, "192.168.1.200") == ("192.168.1.200", "fd12:3456::200", "fd12:3456::/64")
    assert P.choisir_adresses(itfs, "192.168.1.200", ipv6=False) == ("192.168.1.200", None, None)
    # Seulement une publique : aucune adresse de piège (jamais d'adresse publique).
    assert P.choisir_adresses([itfs[3]], "203.0.113.9") == (None, None, None)
    sans_ula = [{"ifname": "eth2", "addr_info": itfs[2]["addr_info"][:2]}]
    assert P.choisir_adresses(sans_ula, None) == ("192.168.1.200", None, None)


# ── registre et lecture ─────────────────────────────────────────────────────────────────────────────────────────

def test_registre_agrege_audite_une_fois_par_heure_et_tourne(tmp_path, monkeypatch):
    t = [1_000_000.0]
    r = P.Registre(tmp_path, maintenant=lambda: t[0])
    ev = {"type": "tcp", "client": "192.168.1.50", "mac": "02:00:00:00:00:50", "port": 38, "domaine": "ipv4update.st",
          **P.empreinte(b"\x01\x02", 64)}
    assert r.noter(dict(ev)) is True
    assert r.noter(dict(ev)) is False                                        # même heure : pas de seconde ligne d'audit
    t[0] += P.AUDIT_INTERVALLE_S
    assert r.noter(dict(ev)) is True
    assert r.noter({"type": "dns", "client": "192.168.1.51", "domaine": "ipv4update.st", "qname": "ipv4update.st"}) is True
    r.sauver()
    a = P.lire_appareils(tmp_path / "appareils.json")
    assert [(x["client"], x["niveau"], x["essais_tcp"], x["requetes_dns"]) for x in a] == [
        ("192.168.1.50", "infection", 3, 0), ("192.168.1.51", "suspect", 0, 1)]
    assert a[0]["ports"] == [(38, 3)] and a[0]["mac"] == "02:00:00:00:00:50" and a[0]["octets"] == 6
    evs = P.lire_evenements(10, tmp_path / "evenements.jsonl")
    assert evs[0]["type"] == "dns" and evs[-1]["sha256"] == P.empreinte(b"\x01\x02", 64)["sha256"]
    monkeypatch.setattr(P, "EVENEMENTS_MAX", 10)
    r.noter(dict(ev))
    r.noter(dict(ev))
    assert (tmp_path / "evenements.jsonl.1").exists() and (tmp_path / "evenements.jsonl.2").exists()


def test_empreinte_bornee():
    e = P.empreinte(b"A" * 5000, 64)
    assert e["octets"] == 5000 and len(e["debut_hex"]) == 128 and len(e["sha256"]) == 64
    assert P.empreinte(b"", 64) == {"octets": 0, "sha256": None, "debut_hex": ""}


def test_domaine_du_port():
    pg = [{"domaine": "a.st", "ports": [38]}, {"domaine": "b.st", "ports": [4444]}, {"domaine": "c.st", "ports": [4444]}]
    assert P.domaine_du_port(pg, 38) == "a.st"
    assert P.domaine_du_port(pg, 4444) is None
    assert P.domaine_du_port(pg, 4444, {"192.168.1.5": "c.st"}, "192.168.1.5") == "c.st"


# ── enregistreur ────────────────────────────────────────────────────────────────────────────────────────────────

ENR = _charger("enregistreur_essai", PKG / "sbin" / "secubox-dns-pieges-enregistreur")


def test_ligne_unbound_redirect_seulement():
    d = {"ipv4update.st"}
    ok = "[1733650000] unbound[812:0] info: ipv4update.st. redirect 192.168.1.50@40123 x.ipv4update.st. A IN"
    assert ENR.analyser_ligne(ok, d) == ("192.168.1.50", "ipv4update.st", "x.ipv4update.st", "A")
    assert ENR.analyser_ligne(ok.replace("redirect", "always_nxdomain"), d) is None
    assert ENR.analyser_ligne(ok.replace("ipv4update.st. redirect", "autre.st. redirect"), d) is None
    assert ENR.analyser_ligne("info: reply: 192.168.1.50 x.st. A IN NOERROR 0.1 0 40", d) is None


class _Voisins:
    def mac(self, ip):
        return "02:00:00:00:00:50"


def test_connexion_lue_bornee_sans_reponse(tmp_path):
    async def scenario():
        sortie = io.StringIO()
        enr = ENR.Enregistreur(registre=P.Registre(tmp_path), voisins=_Voisins(), sortie_audit=sortie)
        enr.etat = {"pieges": [{"domaine": "ipv4update.st", "ports": [38]}],
                    "reglages": {"octets_max": 64, "delai_s": 1, "hex_max": 8}}
        srv = await asyncio.start_server(enr.connexion, "127.0.0.1", 0)
        port = srv.sockets[0].getsockname()[1]
        lecteur, ecrivain = await asyncio.open_connection("127.0.0.1", port)
        ecrivain.write(b"\x00\x00\x00\x01" + b"B" * 200)
        await ecrivain.drain()
        recu = await asyncio.wait_for(lecteur.read(100), timeout=5)
        ecrivain.close()
        srv.close()
        await srv.wait_closed()
        await asyncio.sleep(0.05)
        return recu, sortie.getvalue(), port
    recu, audit, port = asyncio.run(scenario())
    assert recu == b""                                                       # rien n'est jamais répondu
    ev = P.lire_evenements(5, tmp_path / "evenements.jsonl")[0]
    assert ev["type"] == "tcp" and ev["octets"] == 64 and ev["debut_hex"] == "0000000142424242"
    assert ev["mac"] == "02:00:00:00:00:50" and ev["port"] == port
    ligne = json.loads(audit.splitlines()[0])
    assert ligne["module"] == "dns-pieges" and ligne["action"] == "piege-dns-essai" and "type=tcp" in ligne["detail"]


def test_aucun_port_sans_garde_nft(tmp_path, monkeypatch):
    etat = tmp_path / "etat.json"
    etat.write_text(json.dumps({"ip4": "127.0.0.1", "nft": "erreur", "pieges": [{"domaine": "a.st", "ports": [38]}]}))
    monkeypatch.setattr(P, "ETAT", etat)
    enr = ENR.Enregistreur(registre=P.Registre(tmp_path), voisins=_Voisins(), sortie_audit=io.StringIO())
    asyncio.run(enr.relire())
    assert enr.serveurs == [] and enr.ecoute is None


# ── ctl root ────────────────────────────────────────────────────────────────────────────────────────────────────

def test_ctl_pose_par_poser_vue_et_nft_valide(tmp_path, monkeypatch):
    ctl = _charger("ctl_pieges_essai", PKG / "sbin" / "secubox-dns-pieges")
    conf = tmp_path / "dns-pieges.toml"
    conf.write_text(DEFAUT.read_text(encoding="utf-8"))
    for nom, val in (("CONFIG", conf), ("RACINE", tmp_path / "etat"), ("ETAT", tmp_path / "etat" / "etat.json"),
                     ("CONF_UNBOUND", tmp_path / "91-secubox-pieges.conf"), ("NFT", tmp_path / "nft.d" / "pieges.nft")):
        monkeypatch.setattr(ctl.P, nom, val)
    (tmp_path / "nft.d").mkdir()
    monkeypatch.setattr(ctl.P, "detecter_adresses", lambda ipv6=True: ("192.168.1.200", None, None))
    poses, nft = [], []

    def faux_poser(chemin, texte, s):
        poses.append((chemin, texte, s.MODULE))
        Path(chemin).write_text(texte)
        return "applique"
    monkeypatch.setattr(ctl, "poser_vue", faux_poser)
    monkeypatch.setattr(ctl, "_nft", lambda args, delai=30: (nft.append(args) or True, ""))
    audits = []
    monkeypatch.setattr(ctl.SystemePieges, "audit", lambda self, a, d="": audits.append((a, d)))
    assert ctl.appliquer() == 0
    assert poses[0][2] == "dns-pieges" and 'redirect' in poses[0][1]
    assert nft[0][0] == "-c" and nft[1][0] == "-f"                           # nft -c avant toute pose
    etat = json.loads((tmp_path / "etat" / "etat.json").read_text())
    assert etat["ok"] and etat["nft"] == "ok" and etat["ip4"] == "192.168.1.200"
    assert audits and audits[-1][0] == "appliquer" and "ipv4update.st" in audits[-1][1]
    # Pas d'adresse LAN : rien n'est posé, l'erreur est notée et auditée.
    monkeypatch.setattr(ctl.P, "detecter_adresses", lambda ipv6=True: (None, None, None))
    assert ctl.appliquer() == 1
    assert audits[-1][0] == "appliquer-refuse"


def test_aucun_reload_complet_ni_flush():
    for f in ("sbin/secubox-dns-pieges", "sbin/secubox-dns-pieges-enregistreur", "debian/postinst", "debian/prerm",
              "api/pieges.py"):
        t = (PKG / f).read_text(encoding="utf-8")
        assert '"reload"' not in t and "unbound-control reload" not in t, f
        assert "flush ruleset" not in t or f == "api/pieges.py", f


# ── API ─────────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.fixture
def api(tmp_path, monkeypatch):
    conf = tmp_path / "dns-pieges.toml"
    conf.write_text(DEFAUT.read_text(encoding="utf-8"))
    monkeypatch.setattr(P, "CONFIG", conf)
    monkeypatch.setattr(P, "ETAT", tmp_path / "etat.json")
    monkeypatch.setattr(P, "APPAREILS", tmp_path / "appareils.json")
    monkeypatch.setattr(P, "EVENEMENTS", tmp_path / "evenements.jsonl")
    monkeypatch.setattr(P, "AUDIT", tmp_path / "audit.log")
    main.app.dependency_overrides.clear()
    yield tmp_path
    main.app.dependency_overrides.clear()


def test_routes_gardees(api):
    c = TestClient(main.app)
    # Lectures : require_lecture (sa politique propre, LAN compris) ; écritures : administrateur réel seulement.
    assert c.post("/pieges", json={"domaine": "c2.exemple.test", "ports": [4444]}).status_code == 401
    assert c.delete("/pieges/ipv4update.st").status_code == 401
    assert c.post("/pieges/retablir").status_code == 401
    garde = {r.path + ":" + ",".join(sorted(r.methods)): [d.call for d in r.dependant.dependencies]
             for r in main.app.routes if getattr(r, "path", "").startswith("/pieges")}
    for k, deps in garde.items():
        assert (auth.require_lecture in deps) if k.endswith(":GET") else (auth.require_jwt in deps), k


def test_ajout_retrait_audites_en_double_tampon(api):
    main.app.dependency_overrides[auth.require_jwt] = lambda: {"sub": "admin"}
    main.app.dependency_overrides[auth.require_lecture] = lambda: {"sub": "admin"}
    c = TestClient(main.app)
    v = c.get("/pieges").json()
    assert [p["domaine"] for p in v["pieges"]] == ["ipv4update.st"] and v["pieges"][0]["applique"] is False
    r = c.post("/pieges", json={"domaine": "C2.Exemple.Test.", "ports": [4444, 4444], "source": "essai, #4591"})
    assert r.status_code == 200 and r.json()["piege"]["domaine"] == "c2.exemple.test" and r.json()["piege"]["ports"] == [4444]
    assert c.post("/pieges", json={"domaine": "c2.exemple.test", "ports": [5555]}).status_code == 409
    assert c.post("/pieges", json={"domaine": "x.exemple.test", "ports": [443]}).status_code == 400
    assert (api / "dns-pieges.toml.precedent").exists()
    assert c.delete("/pieges/c2.exemple.test").status_code == 200
    assert c.delete("/pieges/c2.exemple.test").status_code == 404
    assert c.post("/pieges/retablir").status_code == 200
    assert {p["domaine"] for p in P.lire_config()["pieges"]} == {"ipv4update.st", "c2.exemple.test"}
    actions = [json.loads(x)["action"] for x in (api / "audit.log").read_text().splitlines()]
    assert actions == ["piege-ajout", "piege-retrait", "piege-retablir"]
    assert "acteur=admin" in (api / "audit.log").read_text()


def test_lecture_des_appareils(api):
    main.app.dependency_overrides[auth.require_lecture] = lambda: {"sub": "lecteur"}
    r = P.Registre(api)
    r.noter({"type": "tcp", "client": "192.168.1.50", "port": 38, "domaine": "ipv4update.st", **P.empreinte(b"x", 8)})
    r.sauver()
    c = TestClient(main.app)
    d = c.get("/pieges/appareils").json()
    assert d["infections"] == 1 and d["appareils"][0]["client"] == "192.168.1.50"
    assert c.get("/pieges/evenements?limit=5").json()["evenements"][0]["port"] == 38


# ── paquet ──────────────────────────────────────────────────────────────────────────────────────────────────────

def test_unites_durcies_et_paquet():
    enr = (PKG / "debian" / "secubox-dns-pieges-enregistreur.service").read_text()
    for ligne in ("User=secubox-dns-pieges", "CapabilityBoundingSet=CAP_NET_BIND_SERVICE\n", "AmbientCapabilities=CAP_NET_BIND_SERVICE",
              "NoNewPrivileges=yes", "ProtectSystem=strict", "ProtectHome=yes", "PrivateTmp=yes", "ProtectKernelTunables=yes",
              "ProtectControlGroups=yes", "RestrictSUIDSGID=yes", "LockPersonality=yes", "UMask=0027",
              "StandardOutput=append:/var/log/secubox/audit.log"):
        assert ligne in enr, ligne
    ctl = (PKG / "debian" / "secubox-dns-pieges.service").read_text()
    for ligne in ("Type=oneshot", "CapabilityBoundingSet=CAP_DAC_OVERRIDE CAP_NET_ADMIN", "NoNewPrivileges=yes", "ProtectSystem=strict",
              "IPAddressDeny=any", "RestrictSUIDSGID=yes"):
        assert ligne in ctl, ligne
    assert "PathChanged=/etc/secubox/dns-pieges.toml" in (PKG / "debian" / "secubox-dns-pieges.path").read_text()
    for p in ("secubox-dns-pieges", "secubox-dns-pieges-enregistreur"):
        a = (PKG / "apparmor" / p).read_text()
        assert f"/usr/sbin/{p} flags=(attach_disconnected) {{" in a and "complain" not in a and "/var/log/secubox/audit.log w," in a
        assert "/bin/sh" not in a and "sudo" not in a.split("#include <tunables/global>")[1]
    rules = (PKG / "debian" / "rules").read_text()
    for f in ("sbin/secubox-dns-pieges ", "sbin/secubox-dns-pieges-enregistreur", "apparmor/secubox-dns-pieges ",
              "conf/dns-pieges.toml", "secubox-dns-pieges.path", "secubox-dns-pieges.timer"):
        assert f in rules, f
    assert "secubox-core (>= 1.8.62~)" in (PKG / "debian" / "control").read_text()
