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
	flag.Parse()
	p := puits.Nouveau(*adresse, *etat, *run)
	if err := p.Lancer(); err != nil {
		log.Fatalf("puits : %v", err)
	}
	log.Printf("puits prêt sur %s", *adresse)
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	<-sig
	p.Fermer()
}
