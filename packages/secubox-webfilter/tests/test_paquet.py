# SPDX-License-Identifier: LicenseRef-CMSD-1.0
"""Le paquet lui-même : profil AppArmor, droits, postinst, unités, route nginx (relecture de sécurité #1962)."""
import re
from pathlib import Path

import pytest

RACINE = Path(__file__).resolve().parent.parent


def lire(rel):
    return (RACINE / rel).read_text(encoding="utf-8")


def test_profil_api_autorise_le_registre_des_sessions_et_interdit_les_secrets():
    p = lire("apparmor/secubox-webfilter")
    api = p[p.index("/usr/sbin/secubox-webfilter-api {"):p.index("/usr/sbin/secubox-webfilter-feed {")]
    assert "/var/lib/secubox/auth/sessions.json r," in api              # sans lui : 401 partout (registre vu vide, #942)
    assert "/var/log/secubox/delegation.log w," in api and "network unix dgram," in api
    assert "deny /etc/secubox/secrets/** r," in api
    assert "/etc/secubox/** r," not in api and "/etc/secubox/secubox.conf r," in api


def test_profil_synchronisation_sans_etc_ssl_complet():
    p = lire("apparmor/secubox-webfilter")
    sync = p[p.index("/usr/sbin/secubox-webfilter-sync {"):]
    assert "/etc/ssl/** r," not in sync and "abstractions/ssl_certs" in sync


def test_dossier_d_etat_reserve_au_compte_du_service():
    t = lire("tmpfiles/secubox-webfilter.conf")
    assert "d /var/lib/secubox/webfilter 0700 secubox-webfilter secubox-webfilter -" in t
    assert "d /var/lib/secubox/webfilter/listes 0700 secubox-webfilter secubox-webfilter -" in t


def test_postinst_ne_donne_pas_le_journal_a_tous_les_services():
    s = lire("debian/postinst")
    assert not re.search(r"^\s*adduser secubox-webfilter systemd-journal", s, re.M)
    assert "deluser secubox-webfilter systemd-journal" in s                 # retiré aussi des installations déjà faites
    assert re.search(r"systemctl daemon-reload\s*\|\|\s*true", s)
    assert "SupplementaryGroups=systemd-journal" in lire("systemd/secubox-webfilter-feed.service")


def test_dependances_declarees():
    dep = lire("debian/control")
    assert re.search(r"\badduser\b", dep) and re.search(r"\biproute2\b", dep)


def test_postrm_purge_les_donnees_et_decharge_le_profil():
    s = lire("debian/postrm")
    assert re.search(r"purge\)[^;]*\n[^\n]*rm -rf /var/lib/secubox/webfilter", s) or "rm -rf /var/lib/secubox/webfilter" in s
    assert "apparmor_parser -R" in s and s.rstrip().endswith("exit 0")


def test_route_nginx_dans_le_dossier_lu_et_erreurs_json_conservees():
    assert "proxy_intercept_errors" not in lire("nginx/webfilter.conf")
    assert "secubox-routes.d" in lire("debian/rules")


def test_le_demon_d_alimentation_ne_demarre_pas_unbound():
    u = lire("systemd/secubox-webfilter-feed.service")
    assert "After=unbound.service" in u and "Wants=unbound.service" not in u


@pytest.mark.parametrize("rel", ["systemd/secubox-webfilter.service", "systemd/secubox-webfilter-feed.service", "systemd/secubox-webfilter-sync.service",
                                 "systemd/secubox-webfilter-sync.path", "systemd/secubox-webfilter-sync.timer", "debian/rules", "debian/postrm"])
def test_en_tete_spdx(rel):
    assert "SPDX-License-Identifier: LicenseRef-CMSD-1.0" in "\n".join(lire(rel).splitlines()[:4])


def test_l_alimentation_lit_le_journal_avec_horodatage():
    assert '"short-unix"' in lire("sbin/secubox-webfilter-feed")


def test_le_lanceur_de_l_api_utilise_une_socket_en_0660():
    s = lire("sbin/secubox-webfilter-api")
    assert "creer_socket" in s and "fd=" in s


# ── phase 2 : contrôleur root et unités d'application (#1962) ────────────────────────────────────────────────────────────────────
def test_service_du_controleur_est_root_deplenche_par_fichier_et_bac_a_sable():
    u = lire("systemd/secubox-webfilter-apply.service")
    assert not re.search(r"^User=", u, re.M) and "Type=oneshot" in u                       # root : dépose la source de secubox-dns-listes
    assert "ExecStart=/usr/sbin/secubox-webfilter-ctl apply" in u
    assert re.search(r"^TimeoutStartSec=(\d+)min$", u, re.M) and int(re.search(r"^TimeoutStartSec=(\d+)min$", u, re.M).group(1)) >= 5    # construction ~150 s
    assert "ExecStopPost" not in u                                                           # la demande est consommée PAR LE CONTRÔLEUR, au début
    assert re.search(r"^StartLimitIntervalSec=\d+", u, re.M) and re.search(r"^StartLimitBurst=\d+", u, re.M)
    for d in ("CapabilityBoundingSet=CAP_CHOWN CAP_DAC_OVERRIDE", "ProtectKernelTunables=true", "RestrictSUIDSGID=true", "ProtectKernelLogs=true"):
        assert d in u, d
    assert re.search(r"^MemoryMax=\d+[MG]$", u, re.M)
    assert "NoNewPrivileges=true" in u and "ProtectSystem=strict" in u and "PrivateTmp=true" in u
    assert "Wants=unbound" not in u and "Requires=unbound" not in u
    rw = [x.lstrip("-") for x in re.search(r"^ReadWritePaths=(.*)$", u, re.M).group(1).split()]
    assert set(rw) == {"/var/lib/secubox-dns-listes/sources", "/var/lib/secubox/webfilter", "/var/lib/secubox-webfilter-ctl", "/var/log/secubox/audit.log"}
    assert "AF_INET" not in u and "IPAddressDeny=any" in u and "IPAddressAllow" not in u          # #3205 : plus d'unbound-control, aucun réseau


def test_la_demande_et_la_minuterie_de_4_heures():
    p = lire("systemd/secubox-webfilter-apply.path")
    assert "PathExists=/var/lib/secubox/webfilter/appliquer.demande" in p and "Unit=secubox-webfilter-apply.service" in p
    t = lire("systemd/secubox-webfilter-apply.timer")
    assert "OnCalendar=*-*-* 04:00:00" in t and "Persistent=true" in t and "Unit=secubox-webfilter-apply.service" in t


def test_la_synchronisation_ne_recharge_jamais_unbound():
    assert "unbound-control" not in lire("systemd/secubox-webfilter-sync.service") and "unbound-control" not in lire("webfilter/sync.py")
    assert "unbound-control" not in lire("webfilter/sources.py")


def test_le_controleur_ne_parle_plus_a_unbound():
    """#3205 : secubox-dns-listes vérifie, recharge et revient en arrière ; le contrôleur dépose sa source et s'arrête là."""
    from webfilter import ctl
    src = lire("webfilter/ctl.py")
    for interdit in ('"restart"', "systemctl", "recharger_unbound", "verifier_unbound", "unbound-control", "unbound-checkconf"):
        assert interdit not in src, interdit
    assert not hasattr(ctl.Systeme, "redemarrer_unbound")


def test_l_api_n_utilise_ni_sudo_ni_la_levee_de_no_new_privileges():
    u = lire("systemd/secubox-webfilter.service")
    assert "NoNewPrivileges=true" in u and "NoNewPrivileges=false" not in u
    for f in ("api/main.py", "webfilter/etat.py"):                                           # l'API ne lance AUCUN sous-processus : elle dépose des fichiers
        assert "subprocess" not in lire(f) and "os.system" not in lire(f), f


def test_postinst_cree_le_dossier_racine_et_active_la_minuterie_et_la_demande():
    s = lire("debian/postinst")
    assert "install -d -m 0700 -o root -g root /var/lib/secubox-webfilter-ctl" in s
    assert "secubox-webfilter-apply.path" in s and "secubox-webfilter-apply.timer" in s


def test_regles_installent_le_controleur_et_la_version_est_0_2_0():
    assert "sbin/secubox-webfilter-ctl" in lire("debian/rules")
    # version X.Y.Z-N~<suite>1 (bookworm puis trixie, #3005) ; l'API /health annonce la même (test_api)
    assert re.match(r"secubox-webfilter \(\d+\.\d+\.\d+-1~(bookworm|trixie)1\) (bookworm|trixie);", lire("debian/changelog"))
    assert "secubox-webfilter (0.2.0-1~bookworm1)" in lire("debian/changelog")
    assert "secubox-webfilter (0.1.0-1~bookworm1)" in lire("debian/changelog")                   # l'historique est conservé


def test_profil_du_controleur_n_ecrit_que_sa_source():
    p = lire("apparmor/secubox-webfilter")
    assert "/usr/sbin/secubox-webfilter-ctl {" in p
    ctl = p[p.index("/usr/sbin/secubox-webfilter-ctl {"):]
    regles = "\n".join(ligne.split("#")[0] for ligne in ctl.splitlines())
    assert "/var/lib/secubox-dns-listes/sources/93-secubox-webfilter.conf rw," in regles
    assert not re.search(r"^\s*/etc/unbound/\S*\s+\S*w", regles, re.M)                         # plus rien n'est écrit dans /etc/unbound
    assert not re.search(r"^\s*/var/lib/secubox-dns-listes/sources/\*", regles, re.M)            # ni les sources des autres générateurs
    assert "unbound-checkconf" not in regles and "unbound-control" not in regles and "network inet" not in regles
    assert "/var/lib/secubox-webfilter-ctl/" in regles


def test_le_readme_decrit_la_phase_2():
    r = lire("README.md")
    for mot in ("profils", "appliquer.demande", "93-secubox-webfilter.conf", "04:00", "ad-guard", "secubox-dns-listes"):
        assert mot in r, mot


def test_exception_root_ecrite_dans_les_regles():
    r = (RACINE.parents[1] / ".claude" / "RULES-CODE.md").read_text(encoding="utf-8")
    assert "secubox-webfilter-apply.service" in r and "test_paquet.py" in r


def test_retrait_du_paquet_retire_le_blocage_et_purge_l_etat_racine():
    pre, post = lire("debian/prerm"), lire("debian/postrm")
    assert "secubox-webfilter-apply.service" in pre                                          # l'application en cours est arrêtée
    assert "rm -f /var/lib/secubox-dns-listes/sources/93-secubox-webfilter.conf" in pre and "secubox-dns-listes" in pre
    assert "unbound-control" not in pre                                                      # #3205 : secubox-dns-listes recompile et recharge
    assert re.search(r"remove\)", pre) and "upgrade" not in pre.split("remove)")[0].split("case")[-1]       # jamais lors d'une simple mise à jour
    assert "rm -rf /var/lib/secubox-webfilter-ctl" in post


def test_textes_a_jour_phase_2():
    c = lire("debian/control")
    assert "aucune zone" not in c.lower() and "phase 1" not in c.lower() and "profils" in c.lower()
    r = lire("README.md")
    assert "Phase 1 : observe seulement" not in r
    assert "surestimation" in r.lower() or "surévalu" in r.lower()                           # limite du comptage « bloqué », dite


def test_unite_de_l_api_inchangee_sans_capacites_elargies():
    assert "CapabilityBoundingSet" not in lire("systemd/secubox-webfilter.service") or "CAP_" not in lire("systemd/secubox-webfilter.service")


def test_postinst_demande_une_synchronisation_quand_les_listes_brutes_manquent():
    s = lire("debian/postinst")
    assert "*.lst" in s and "sync.demande" in s                              # après une mise à jour 0.1.0 → 0.2.0 : aucune .lst avant la prochaine synchronisation
    assert 'listes/adulte' not in s                                          # l'ancien critère (le dossier existe) ne suffit plus


def test_profil_du_controleur_peut_consommer_la_demande_d_application_2441():
    """Le contrôleur efface appliquer.demande dès le début ; sans `w` AppArmor refuse, le service échoue, l'unité .path atteint sa limite et « Appliquer » répond 409."""
    p = lire("apparmor/secubox-webfilter")
    ctl = p[p.index("/usr/sbin/secubox-webfilter-ctl {"):]
    assert re.search(r"^\s*/var/lib/secubox/webfilter/appliquer\.demande\s+rw,", ctl, re.M)
    # la demande de synchronisation reste hors de portée du contrôleur
    assert "sync.demande" not in ctl


def test_la_configuration_est_rendue_au_service_par_le_controleur_3172():
    """#3172 : config.json réécrit par root en 0600 n'était plus lisible par l'API. systemd-tmpfiles ne peut pas le reprendre (« unsafe path
    transition » : /var/lib/secubox appartient à secubox) : c'est le contrôleur root qui le rend, par descripteur. Le postinst lui dépose une
    demande d'application si le fichier n'appartient pas au service ; le profil du contrôleur peut changer son propriétaire."""
    assert "config.json" not in lire("tmpfiles/secubox-webfilter.conf")
    p = lire("apparmor/secubox-webfilter")
    ctl = p[p.index("/usr/sbin/secubox-webfilter-ctl {"):]
    assert "/var/lib/secubox/webfilter/config.json r," in ctl and "owner /var/lib/secubox/webfilter/config.json w," in ctl   # écrire : seulement tant que root le possède
    assert "/var/lib/secubox/webfilter/config.json rw," not in ctl
    post = lire("debian/postinst")
    assert '[ ! -L "$cfg" ]' in post and 'stat -c %u "$cfg"' in post and "id -u secubox-webfilter" in post
    assert "runuser -u secubox-webfilter -- /usr/bin/touch /var/lib/secubox/webfilter/appliquer.demande" in post


def test_sync_reseau_absent_ni_echec_ni_tempete_et_audit_par_acl():
    """#4223 : 75 est un succès pour systemd ; l'ACL d'audit est posée par root avant chaque passage."""
    u = lire("systemd/secubox-webfilter-sync.service")
    assert "SuccessExitStatus=75" in u
    assert "ExecStartPre=+-/usr/sbin/secubox-webfilter-audit-acl" in u
    assert "sbin/secubox-webfilter-audit-acl" in lire("debian/rules")
    assert '":-w-"' in lire("sbin/secubox-webfilter-audit-acl") or ":-w-" in lire("sbin/secubox-webfilter-audit-acl")
    assert "O_NOFOLLOW" in lire("sbin/secubox-webfilter-audit-acl")
