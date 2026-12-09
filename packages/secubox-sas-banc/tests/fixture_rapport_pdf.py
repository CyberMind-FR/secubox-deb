# SPDX-License-Identifier: LicenseRef-CMSD-1.0
# Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
# Source-Disclosed License — All rights reserved except as expressly granted.
# See LICENCE-CMSD-1.0.md for terms.

"""Rapport factice d'un passage (#4574, 0.10.0), calqué sur un passage réel du banc ; adresses de documentation."""

ID = "20261209054435-ff6b8f4f"
SHA_COPIE = "60c4d6e27888cbd6fc724fbefcf20e75d86796efe30c668062f2076abfefa653"


def rapport() -> dict:
    sec = {"genre": "relance", "chemin": "/tmp/.udevd_cache", "trace": "qemu", "appels": 97,
           "ouverts": ["/proc/self/exe", "/sys/class/net/eth0/address", "/etc/machine-id", "/proc/1/comm"],
           "crees": ["/usr/lib/systemd/systemd-journald (refusé)", "/lib/systemd/systemd-journald"],
           "supprimes": ["/tmp/banc/r1 (refusé)"], "renommes": [], "connexions": ["203.0.113.9:38"],
           "memfd": ["?"], "execve": ["/lib/systemd/systemd-journald"], "sha256": SHA_COPIE}
    return {
        "id": ID, "arch": "aarch64", "sha256": "2b06872b3a9264b27fedd8db010823be523791c438d2cf395ce8f796adfe9707",
        "taille": 518550, "duree": 90, "compte": "racine", "debut": "2026-12-09T05:44:35Z",
        "fin": "2026-12-09T05:47:10Z", "echeance": False, "code_sortie": 0, "erreur": None,
        "strace": {"octets": 1630, "tronque": False},
        "persistance": [{"zone": "rootfs", "chemin": "/lib/systemd/systemd-journald", "taille": 185400,
                         "sha256": SHA_COPIE}],
        "fichiers": [{"zone": "tmpfs", "chemin": "/tmp/.udevd_cache", "taille": 185400, "sha256": SHA_COPIE},
                     {"zone": "tmpfs", "chemin": "/tmp/.bot_debug.log", "taille": 233, "sha256": "9" * 64},
                     {"zone": "tmpfs", "chemin": "/tmp/banc/r1", "taille": 185400, "sha256": SHA_COPIE},
                     {"zone": "rootfs", "chemin": "/lib/systemd/systemd-journald", "taille": 185400,
                      "sha256": SHA_COPIE}],
        "textes": [{"zone": "tmpfs", "chemin": "/tmp/.bot_debug.log", "taille": 233, "sha256": "9" * 64,
                    "entree": "textes/00-.bot_debug.log"}],
        "contacts_total": 3,
        "contacts": [{"proto": "tcp", "dest": "198.51.100.7", "port": 80}],
        "contacts_groupes": [{"proto": "tcp", "port": 80, "destinations": 1, "paquets": 8,
                              "exemples": ["198.51.100.7"]},
                             {"proto": "udp", "port": 53, "destinations": 1, "paquets": 2,
                              "exemples": ["2001:db8::7"]}],
        "c2": [{"proto": "tcp", "dest": "10.101.0.1", "port": 38, "octets": 32,
                "fichier": "c2/001-10.101.0.1_38.bin"}],
        "c2_total": 1,
        "c2_groupes": [{"proto": "tcp", "port": 38, "signature": "hex:a4e8ed37b8bf6dbf", "flux": 1, "octets": 32,
                        "exemples": ["203.0.113.50"]}],
        "executions": [{"genre": "echantillon", "chemin": None, "trace": "qemu", "appels": 30,
                        "memfd": ["?"], "execve": ["/proc/self/fd/3"]}, sec],
        "relances": [{"chemin": "/tmp/.udevd_cache", "arch": "aarch64", "sha256": SHA_COPIE, "taille": 185400,
                      "fichier": "relances/1.txt", "code_sortie": 0, "section": sec}],
        "anti_analyse": {"fichier": "/tmp/.bot_debug.log", "score": 25,
                         "criteres": [["tracer_pid", 0], ["timing", 0], ["network_blackhole", 15],
                                      ["pid_density", 10]]},
        "apercus": [{"chemin": "/tmp/.bot_debug.log", "genre": "texte", "taille": 233,
                     "lignes": ["[antire] tracer_pid: +0", "[antire] network_blackhole: +15"]},
                    {"chemin": "c2/001-10.101.0.1_38.bin", "genre": "binaire", "taille": 32,
                     "lignes": ["ce 2e da 9a", "aucun texte lisible"]}],
        "alerte": {"niveau": "rouge", "raisons": ["persistance : /lib/systemd/systemd-journald"]},
        "analyse": {"kb_version": "2026-12-08.1", "verdict": "📶 charge qui parle au réseau : 2 cibles/min",
                    "inconnues": [{"proto": "tcp", "port": 38, "signature": "hex:a4e8ed37b8bf6dbf", "flux": 1}],
                    "techniques": [
                        {"id": "T1222.002", "nom": "File and Directory Permissions Modification", "tactique":
                         "Évasion", "resume": "droits d'exécution posés", "url":
                         "https://attack.mitre.org/techniques/T1222/002/",
                         "preuves": ["strace : 24 fchmodat(AT_FDCWD,\"/lib/systemd/systemd-journald\",0755) = 0"]},
                        {"id": "T1036.005", "nom": "Masquerading", "tactique": "Évasion",
                         "resume": "copie sous un nom du système", "url":
                         "https://attack.mitre.org/techniques/T1036/005/",
                         "preuves": ["fichier déposé : /lib/systemd/systemd-journald"]}],
                    "chronologie": {"pas_s": 1, "paquets": [4] + [0] * 89 + [10]}},
    }
