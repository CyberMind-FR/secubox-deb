// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

// sbx-banc-puits : puits du banc simulateur HG-06 (#4574). Écoute sur 10.101.0.1 seulement ; voir internal/puits.
package main

import (
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/CyberMind-FR/secubox-deb/secubox-sas-banc/internal/puits"
)

func main() {
	adresse := flag.String("adresse", puits.AdresseBanc, "adresse d'écoute (jamais non spécifiée)")
	etat := flag.String("etat", "/var/lib/secubox-sas-banc", "racine des passages")
	run := flag.String("run", "/run/secubox-sas-banc", "répertoire d'exécution (passage, puits-pret)")
	canal := flag.Int("canal-c2", 0, "port de l'écouteur de canal C2 (texte non tronqué, seul relais Tor) ; 0 = désactivé")
	c2aut := flag.String("c2-autorise", "", "répertoire des autorisations root du relais C2 (DeviceLab) ; vide = sans objet")
	flag.Parse()
	p := puits.Nouveau(*adresse, *etat, *run)
	p.CanalC2 = *canal
	p.C2Autorise = *c2aut
	if err := p.Lancer(); err != nil {
		log.Fatalf("puits : %v", err)
	}
	log.Printf("puits prêt sur %s", *adresse)
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	<-sig
	p.Fermer()
}
