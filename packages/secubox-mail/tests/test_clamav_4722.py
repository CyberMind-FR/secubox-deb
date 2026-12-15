# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.
"""#4722 lot 3a — antivirus déporté (gk6) côté box courrier : base SBX signée (confiance, auto-alimentation, double
tampon), module rspamd (fichier étranger intouché, migration, retour arrière), sonde, collecte labo (raisons, plafonds,
dédoublonnage, MIME sans privilège, écritures par descripteur, aucune adresse en clair). lxc-attach est remplacé."""
import email.message
import hashlib
import importlib.machinery
import importlib.util
import json
import os
import types
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

PKG = Path(__file__).resolve().parents[1]
SAS = PKG.parent / "secubox-sas-analyse"
GK6 = PKG.parent / "secubox-clamav" / "lib" / "maillage.py"


def _charger(nom, chemin):
    loader = importlib.machinery.SourceFileLoader(nom, str(chemin))
    spec = importlib.util.spec_from_loader(nom, loader)
    m = importlib.util.module_from_spec(spec)
    loader.exec_module(m)
    return m


C = _charger("clamav_sbx", PKG / "lib" / "mail" / "clamav.py")
ZIPAE = _charger("zipae_test", SAS / "sas_analyse" / "zipae.py")


def R(rc=0, out=b""):
    return types.SimpleNamespace(returncode=rc, stdout=out, stderr=b"")


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(C, "AUDIT_LOG", str(tmp_path / "audit.log"))
    monkeypatch.setattr(C, "ETAT_DIR", str(tmp_path / "etat"))
    monkeypatch.setattr(C, "PUBLIC_DIR", str(tmp_path / "public"))
    for nom, attr in (("analyse", "SAS_ANALYSE"), ("ech", "SAS_ECHANTILLONS"), ("sites", "SAS_SITES"),
                      ("sas-etat", "SAS_ETAT"), ("yara", "SAS_YARA")):
        (tmp_path / nom).mkdir()
        monkeypatch.setattr(C, attr, str(tmp_path / nom))
    monkeypatch.setattr(C, "CONFIG", str(tmp_path / "absent.toml"))
    return tmp_path


def conf(**k):
    return {**{a: (list(b) if isinstance(b, list) else b) for a, b in C.CONF_DEFAUT.items()}, **k}


def fiche(d, sha, taille=100, famille=None, statut="confirmee", elf=False, site=None):
    x = {"local": {"sha256": sha, "taille": taille, "elf": {"valide": elf}},
         "famille": {"nom": famille, "statut": statut} if famille else {}}
    if site:
        x["site"] = site
    (d / f"{sha}.json").write_text(json.dumps(x))


def audits(env):
    p = env / "audit.log"
    return [json.loads(x) for x in p.read_text().splitlines()] if p.exists() else []


# ─── Conf ─────────────────────────────────────────────────────────────────────
def test_conf_defauts_prudents(env):
    c = C.lire_conf()
    assert c["actif"] is False and c["serveur"] == "" and c["yara"] is False
    assert c["collecte_raisons"] == ["virus", "usurpation"]


@pytest.mark.parametrize("ligne", ['serveur = "gk6.example; rm"', 'collecte_raisons = ["tout"]',
                                   'yara_permises = ["../x.yar"]', 'actif = "oui"', 'nom_serveur = "A B"'])
def test_conf_refuse(env, tmp_path, ligne):
    p = tmp_path / "m.toml"
    p.write_text("[clamav]\n" + ligne + "\n")
    with pytest.raises(ValueError):
        C.lire_conf(str(p))


def test_conteneur_valide():
    assert C.conteneur_valide("mail") == "mail"
    for x in ("../x", "-n", "a b", "x" * 40):
        with pytest.raises(ValueError):
            C.conteneur_valide(x)
    assert C.main(["etat", "--conteneur", "../x"]) == 2


# ─── Base SBX : confiance ─────────────────────────────────────────────────────
def test_confirmees_ou_botnet_seulement_jamais_le_courrier(env):
    a, b, c, d, e, f = ("a" * 64, "b" * 64, "c" * 64, "d" * 64, "e" * 64, "f" * 64)
    fiche(env / "analyse", a, famille="Gafgyt v2!")
    fiche(env / "analyse", b, elf=True)                          # ELF valide SEUL : plus suffisant
    fiche(env / "analyse", c, famille="Mirai", statut="a_confirmer")
    fiche(env / "analyse", d)                                    # botnet du registre
    fiche(env / "analyse", e, famille="Mirai", site="mail")      # venue du courrier : jamais
    fiche(env / "analyse", f, famille="Mirai")                   # listée par le site mail : jamais
    (env / "sas-etat" / "banc" / "botnets").mkdir(parents=True)
    (env / "sas-etat" / "banc" / "botnets" / "registre.json").write_text(json.dumps({"botnets": {"x": {"elements": [d]}}}))
    (env / "sites" / "mail").mkdir()
    (env / "sites" / "mail" / "echantillons.json").write_text(json.dumps({"echantillons": {f: {}}}))
    s = C.sources_signatures(exclus=C.exclus_site_mail())
    assert [x[0] for x in s] == [a, d]
    assert s[0][2] == f"Sbx.Lab.Gafgytv2-{a[:12]}" and s[1][2] == f"Sbx.Lab.Botnet-{d[:12]}"


def test_pieces_collectees_exclues(env):
    a = "a" * 64
    fiche(env / "analyse", a, famille="Mirai")
    db = C.base(str(env / "c.db"))
    db.execute("INSERT INTO pieces VALUES (?, 'x', 'x', 1, 'virus', '', 1, 'x', 0)", (a,))
    assert C.sources_signatures(exclus=C.exclus_site_mail(db)) == []


def test_hsb_canari_eicar_dedoublonnage():
    t = C.generer_hsb([("a" * 64, 10, "Sbx.Lab.X-aaaa")] * 2, serie=42)
    lg = t.strip().splitlines()
    assert lg[0] == f"{hashlib.sha256(C.CANARI).hexdigest()}:{len(C.CANARI)}:Sbx.Canari-s42"
    assert lg[1].split(":")[:2] == [hashlib.sha256(C.EICAR).hexdigest(), "68"]
    assert len(lg) == 3 and all(C.RE_LIGNE_HSB.fullmatch(x) for x in lg)


def test_yara_jamais_par_defaut_liste_blanche(env):
    (env / "yara" / "sbx-mirai.yar").write_text("rule x { condition: true }")
    (env / "yara" / "sbx-mozi.yar").write_text("rule y { condition: true }")
    assert list(C.jeu_signatures(conf(), 1)) == ["sbx.hsb"]
    assert list(C.jeu_signatures(conf(yara=True, yara_permises=["sbx-mozi.yar"]), 1)) == ["sbx.hsb", "sbx-mozi.yar"]


# ─── Publication signée ───────────────────────────────────────────────────────
def test_publier_signe_verifiable_par_gk6_double_tampon(env):
    fiche(env / "analyse", "a" * 64, famille="Mirai")
    k = Ed25519PrivateKey.generate()
    db = C.base(str(env / "c.db"))
    r = C.publier_signatures(conf(), db, cle=k)
    assert r["change"] and r["nombre"] == 3
    b = (env / "public" / "sbx.bundle").read_bytes()
    pub = (env / "public" / "sbx-signature.pub").read_bytes()
    gk6 = _charger("maillage_gk6", GK6)
    p = gk6.verifier_paquet(b, pub)                     # le vérificateur de gk6 accepte le paquet de gk2
    assert p["serie"] == r["serie"] and "a" * 64 in p["fichiers"]["sbx.hsb"]
    assert oct((env / "public").stat().st_mode & 0o777) == "0o755"
    # même contenu : rien n'est republié ; contenu changé : l'ancien est gardé en .avant
    assert C.publier_signatures(conf(), db, cle=k)["change"] is False
    fiche(env / "analyse", "b" * 64, famille="Gafgyt")
    assert C.publier_signatures(conf(), db, cle=k)["change"] is True
    assert (env / "public" / "sbx.bundle.avant").read_bytes() == b
    assert any(a["action"] == "clamav_signatures_publiees" for a in audits(env))


def test_paquet_falsifie_refuse_par_les_deux_cotes(env):
    k, autre = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    b = C.signer_paquet(autre, {"sbx.hsb": C.generer_hsb([], 1)}, 1, "e")
    with pytest.raises(ValueError):
        C.verifier_paquet(b, C.publique_pem(k))


# ─── rspamd ───────────────────────────────────────────────────────────────────
class Conteneur:
    def __init__(self, av="", configtest_ok=True, actifs=(), lecture_ko=False):
        self.av, self.ok, self.actifs, self.appels, self.lecture_ko = av, configtest_ok, set(actifs), [], lecture_ko

    def __call__(self, ct, *cmd, entree=None, timeout=60):
        self.appels.append(cmd)
        if cmd[0] == "sh" and cmd[2] == C.S_AV_LIRE:
            if self.lecture_ko:
                return R(1)
            return R(0, self.av.encode()) if self.av else R(10)
        if cmd[0] == "sh" and cmd[2] == C.S_AV_ECRIRE:
            self.av = entree.decode()
            return R()
        if cmd[:2] == ("rspamadm", "configtest"):
            return R(0 if self.ok else 1)
        if cmd[:3] in (("systemctl", "is-enabled", "--quiet"), ("systemctl", "is-active", "--quiet")):
            return R(0 if cmd[3] in self.actifs or cmd[3] == "rspamd" else 1)
        return R()

    def scripts(self):
        return [c[2] for c in self.appels if c[0] == "sh"]


def test_rspamd_pose_vers_gk6_delai_court(env):
    k = Conteneur()
    assert C.deployer_rspamd("mail", conf(serveur="10.10.0.11"), k)
    assert k.av.startswith(C.MARQUE) and 'servers = "10.10.0.11:3310"' in k.av and "timeout = 3.0" in k.av
    assert "action" not in k.av.split("clamav {")[1]
    assert k.scripts()[-1] == C.S_AV_NETTOYER          # copie retirée seulement après succès


def test_rspamd_fichier_etranger_jamais_touche(env):
    k = Conteneur(av="clamav { servers = \"/run/x\"; }\n")
    with pytest.raises(RuntimeError):
        C.deployer_rspamd("mail", conf(serveur="10.10.0.11"), k)
    assert not any(c[0] in ("rm",) or (c[0] == "sh" and c[2] == C.S_AV_ECRIRE) for c in k.appels)
    assert C.retirer_rspamd("mail", k) is False
    assert audits(env)[-1]["action"] == "clamav_rspamd_etranger"


def test_rspamd_ancien_chemin_migre_copie_gardee(env):
    k = Conteneur(av='clamav {\n  servers = "10.100.0.1:3310";\n}\n')
    assert C.deployer_rspamd("mail", conf(serveur="10.10.0.11"), k)
    assert C.S_AV_MIGRER in k.scripts()
    assert any(a["action"] == "clamav_rspamd_migre" for a in audits(env))


def test_rspamd_configtest_refuse_retour_arriere(env):
    k = Conteneur(configtest_ok=False)
    with pytest.raises(RuntimeError):
        C.deployer_rspamd("mail", conf(serveur="10.10.0.11"), k)
    assert C.S_AV_RESTAURER in k.scripts() and C.S_AV_NETTOYER not in k.scripts()


def test_clamd_local_arrete_une_fois(env):
    k = Conteneur(actifs={"clamav-daemon", "clamav-freshclam"})
    assert C.arreter_clamd_local("mail", k)
    assert ("systemctl", "disable", "--now", "clamav-daemon", "clamav-freshclam") in k.appels
    assert C.arreter_clamd_local("mail", Conteneur()) is False


def test_lua_entete_injoignable():
    lua = (PKG / "templates" / "rspamd" / "sbx_arc_en_ciel.lua").read_text()
    assert "task:has_symbol('CLAM_VIRUS_FAIL') and 'injoignable'" in lua
    # l'en-tête est posé AVANT le retour anticipé « couleurs désactivées »
    assert lua.index("['X-SBX-Antivirus'] = { value = av") < lua.index("if not seuils.actif then return end\n    if boite_authentifiee")
    assert "['X-SBX-Antivirus'] = 0" in lua                 # un en-tête venu de l'extérieur est retiré
    assert "'sbx:antivirus:'" in lua


# ─── Sonde ────────────────────────────────────────────────────────────────────
def test_sonde_versions_memoire_serie():
    rep = {b"zPING\0": "PONG", b"zVERSION\0": "ClamAV 1.4.3/27850/Mon Dec 15 08:21:02 2026",
           b"zSTATS\0": "POOLS: 1\nMEMSTATS: heap 12.5M mmap 0.2M used 10M free 2M releasable 0M pools 1 pools_used 900.1M pools_total 950.3M\nEND",
           b"zINSTREAM\0": "stream: Sbx.Canari-s1734.UNOFFICIAL FOUND"}
    s = C.sonder(conf(serveur="10.10.0.11"), client=lambda h, p, c, flux=None, delai=5.0: rep[c])
    assert s["joignable"] and s["officielle"] == {"moteur": "1.4.3", "daily": 27850, "date": "Mon Dec 15 08:21:02 2026"}
    assert s["memoire_mo"] == 963.0 and s["sbx_serie"] == 1734


def test_sonde_injoignable():
    def client(*a, **k):
        raise ConnectionRefusedError
    s = C.sonder(conf(serveur="10.10.0.11"), client=client)
    assert s["joignable"] is False and s["erreur"] == "ConnectionRefusedError"


# ─── Collecte ─────────────────────────────────────────────────────────────────
def courriel(couleur, pieces, exp="alice.secret@exemple.fr"):
    m = email.message.EmailMessage()
    m["From"] = exp
    m["To"] = "bob.prive@exemple.org"
    m["Subject"] = "facture"
    if couleur:
        m["X-SBX-Couleur"] = couleur
    m.set_content("bonjour")
    for nom, data in pieces:
        m.add_attachment(data, maintype="application", subtype="octet-stream", filename=nom)
    return m.as_bytes()


CHEMIN = "/var/vmail/exemple.fr/alice.secret/.Quarantaine/cur/1765000000.M1P2.mail:2,S"


class Boites:
    def __init__(self, messages):
        self.messages, self.lus = messages, []

    def __call__(self, ct, *cmd, entree=None, timeout=60):
        if cmd[0] == "sh" and cmd[2] == C.S_LISTER:
            lignes = [f"{1765000000 + i}.0 {p}" for i, p in enumerate(self.messages)]
            lignes += ["1.0 /etc/shadow", "2.0 /var/vmail/x/../y/.Quarantaine/cur/z", "pas-une-ligne"]
            return R(0, "\n".join(lignes).encode())
        if cmd[0] == "sh" and cmd[2] == C.S_LIRE:
            self.lus.append(cmd[4])
            return R(0, self.messages[cmd[4]][: int(cmd[5])])
        return R()


def test_collecte_raisons_listees_chiffree_dedoublonnee_sans_adresse(env):
    charge = b"MZ-charge-de-test" * 10
    msgs = {CHEMIN: courriel("violet; raison=virus", [("facture.EXE", charge), ("copie.exe", charge)]),
            CHEMIN.replace("M1P2", "M3P4"): courriel("violet; raison=usurpation", [("x.pdf", charge)]),
            CHEMIN.replace("M1P2", "M9P9"): courriel("violet; raison=score", [("s.bin", b"score")]),
            CHEMIN.replace("M1P2", "M5P6"): courriel("jaune; raison=inconnu", [("y.bin", b"autre")]),
            CHEMIN.replace("M1P2", "M7P8"): courriel(None, [("z.bin", b"z")])}
    db = C.base(str(env / "c.db"))
    b = C.collecter("mail", conf(), Boites(msgs), db, zipae=ZIPAE)
    sha = hashlib.sha256(charge).hexdigest()
    assert b["messages"] == 2 and b["pieces"] == 1 and b["doublons"] == 1 and b["hors_raisons"] == 1
    site = env / "sites" / "mail"
    z = site / "echantillons" / f"{sha}.zip"
    assert oct(z.stat().st_mode & 0o777) == "0o640" and oct(site.stat().st_mode & 0o777) == "0o750"
    nom, clair = ZIPAE.lire(z.read_bytes())
    assert clair == charge and nom == sha
    assert json.loads((site / "echantillons.json").read_text())["echantillons"][sha]["type"] in ("piece-mail-exe", "piece-mail-pdf")
    tout = (env / "audit.log").read_text() + (site / "echantillons.json").read_text() + \
        "\n".join(str(r) for t in ("pieces", "messages", "kv") for r in db.execute(f"SELECT * FROM {t}"))
    for interdit in ("alice", "bob", "exemple", "facture", "copie", "Quarantaine"):
        assert interdit not in tout
    # second passage : les messages déjà vus (violets ou non) ne sont même plus lus
    bx = Boites(msgs)
    assert C.collecter("mail", conf(), bx, db, zipae=ZIPAE)["messages"] == 0
    assert bx.lus == []


def test_collecte_plafonds_et_commit_par_message(env):
    c = conf(pieces_max_jour=2, piece_max_ko=1, message_max_ko=64)
    msgs = {CHEMIN.replace("M1P2", f"M{i}"): courriel("violet; raison=virus", [(f"p{i}.bin", bytes([i]) * 100)])
            for i in range(5)}
    msgs[CHEMIN.replace("M1P2", "Mgros")] = courriel("violet; raison=virus", [("g.bin", b"g" * 2048)])
    msgs[CHEMIN.replace("M1P2", "Menorme")] = courriel("violet; raison=virus", [("e.bin", os.urandom(80 * 1024))])
    db = C.base(str(env / "c.db"))
    b = C.collecter("mail", c, Boites(msgs), db, zipae=ZIPAE)
    assert b["pieces"] == 2 and b["plafonnees"] == 3 and b["trop_grandes"] == 1
    assert len(list((env / "sites" / "mail" / "echantillons").glob("*.zip"))) == 2
    assert C.lister("mail", c, db, Boites(msgs)) == []


def test_collecte_message_illisible_note(env):
    db = C.base(str(env / "c.db"))
    b = C.collecter("mail", conf(), Boites({CHEMIN: b"x"}), db, zipae=ZIPAE, mime=lambda brut, m: None)
    assert b["illisibles"] == 1
    assert db.execute("SELECT raison FROM messages").fetchone()[0] == "illisible"


def test_mime_enfant_reel_borne(env):
    charge = b"piece" * 50
    d = C.lire_mime(courriel("violet; raison=virus", [("a.bin", charge)]), 1024 * 1024)
    assert d["couleur"] == "violet" and d["raison"] == "virus" and d["pieces"][0][1] == charge
    # message hostile (MIME imbriqué très profond) : illisible, jamais d'exception chez l'appelant
    profond = b"Content-Type: multipart/mixed; boundary=b\r\n\r\n" + b"--b\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n" * 5000
    assert C.lire_mime(profond, 1024) is None or C.lire_mime(profond, 1024)["pieces"] == []


def test_site_lien_symbolique_refuse(env, tmp_path):
    ailleurs = tmp_path / "ailleurs"
    ailleurs.mkdir()
    os.symlink(ailleurs, env / "sites" / "mail")
    with pytest.raises(OSError):
        C.collecter("mail", conf(), Boites({CHEMIN: courriel("violet; raison=virus", [("a", b"abc" * 10)])}),
                    C.base(str(env / "c.db")), zipae=ZIPAE)
    assert list(ailleurs.iterdir()) == []


def test_piece_deja_connue_du_labo_non_redeposee(env):
    charge = b"deja-vu" * 20
    sha = hashlib.sha256(charge).hexdigest()
    (env / "analyse" / f"{sha}.json").write_text("{}")
    b = C.collecter("mail", conf(), Boites({CHEMIN: courriel("violet; raison=virus", [("a.bin", charge)])}),
                    C.base(str(env / "c.db")), zipae=ZIPAE)
    assert b["deja_connues"] == 1 and b["pieces"] == 0


def test_sans_labo_rien(env, tmp_path):
    b = C.collecter("mail", conf(), Boites({}), C.base(str(env / "c.db")), zipae=object(),
                    sites_dir=str(tmp_path / "pas" / "de" / "labo"))
    assert "labo absent" in b["note"]


def test_lecture_conteneur_verifie_le_chemin_reel():
    assert "realpath -e" in C.S_LIRE and '[ "$r" = "$1" ] || exit 6' in C.S_LIRE
    for c in ("/etc/shadow", "/var/vmail/a/b/.Quarantaine/cur/../../x", "/var/vmail/a/b/INBOX/cur/x"):
        assert not (C.RE_CHEMIN.fullmatch(c) and ".." not in c)


def test_etat(env):
    e = C.construire_etat(C.base(str(env / "c.db")), conf(), {"joignable": False}, None,
                          [{"jour": "x", "virus": 1, "injoignable": 3}], [])
    assert e["detections"][0] == {"jour": "x", "n": 1, "injoignable": 3}
    assert e["collecte"]["raisons"] == ["virus", "usurpation"]


def test_unite_durcie_et_prerm():
    u = (PKG / "debian" / "secubox-mail-clamav.service").read_text()
    for k in ("ProtectSystem=strict", "PrivateDevices=true", "CapabilityBoundingSet=", "RestrictAddressFamilies=", "ProtectKernelTunables=true", "RestrictSUIDSGID=true", "LockPersonality=true",
              "MemoryMax=", "TimeoutStartSec=", "ReadWritePaths=/run /var/lib/secubox/mail"):
        assert k in u
    assert "ProtectControlGroups" not in u.replace("# ProtectControlGroups", "").split("ExecStart")[1]
    assert "disable --now secubox-mail-clamav.timer" in (PKG / "debian" / "prerm").read_text()


def test_rspamd_lecture_en_echec_rien_ecrit(env):
    k = Conteneur(lecture_ko=True)
    with pytest.raises(RuntimeError):
        C.deployer_rspamd("mail", conf(serveur="10.10.0.11"), k)
    with pytest.raises(RuntimeError):
        C.retirer_rspamd("mail", k)
    assert not any(c[0] == "rm" or (c[0] == "sh" and c[2] in (C.S_AV_ECRIRE, C.S_AV_SAUVER)) for c in k.appels)


def test_rspamd_refus_garde_si_couleurs_inactives(env, tmp_path, monkeypatch):
    p = tmp_path / "m.toml"
    p.write_text("[couleurs]\nactif = false\n")
    monkeypatch.setattr(C, "CONFIG", str(p))
    k = Conteneur()
    C.deployer_rspamd("mail", conf(serveur="10.10.0.11"), k)
    assert 'action = "reject";' in k.av
    p.write_text("[couleurs]\nactif = true\n")
    k2 = Conteneur()
    C.deployer_rspamd("mail", conf(serveur="10.10.0.11"), k2)
    assert "action" not in k2.av.split("clamav {")[1]


def test_piece_deja_connue_reste_signable(env):
    a = "a" * 64
    fiche(env / "analyse", a, famille="Mirai")
    db = C.base(str(env / "c.db"))
    db.execute("INSERT INTO pieces VALUES (?, 'x', 'x', 1, 'virus', '', 1, 'x', 1)", (a,))
    assert [x[0] for x in C.sources_signatures(exclus=C.exclus_site_mail(db))] == [a]


def test_nft_gk2_seul_conteneur_mail(env, tmp_path):
    r = C.regles_nft_gk2("10.10.0.11", 3310, "10.100.0.10")
    assert 'ip daddr 10.10.0.11 tcp dport 3310 ip saddr != 10.100.0.10 counter drop' in r
    appels = []

    def run(cmd, **k):
        appels.append(cmd)
        if cmd[0] == "lxc-info":
            return types.SimpleNamespace(returncode=0, stdout="10.100.0.10\n")
        return types.SimpleNamespace(returncode=1 if cmd[:2] == ["nft", "-c"] else 0, stdout="")
    with pytest.raises(RuntimeError):
        C.poser_nft_gk2("mail", conf(serveur="10.10.0.11"), run, chemin=str(tmp_path / "g.nft"))
    assert not any(c[:2] == ["nft", "-f"] for c in appels)


def test_unite_garde_cap_setfcap_pour_lxc_attach():
    # gk2 15/12 : sans CAP_SETFCAP dans le CapabilityBoundingSet, lxc-attach échoue sous l'unité durcie.
    import pathlib
    for f in ("packages/secubox-mail/debian/secubox-mail-clamav.service",
              "packages/secubox-clamav/systemd/secubox-clamav-sbx.service"):
        ligne = [l for l in (pathlib.Path(__file__).resolve().parents[3] / f).read_text().splitlines()
                 if l.startswith("CapabilityBoundingSet=")][0]
        assert "CAP_SETFCAP" in ligne and "CAP_SYS_ADMIN" in ligne
