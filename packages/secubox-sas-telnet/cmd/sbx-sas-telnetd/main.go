// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

// sbx-sas-telnetd — le faux telnet du sas (#4396). Tourne SEUL dans le conteneur LXC « sas-telnet » (rootfs en
// lecture seule, sans shell ni outil, sans route). Écoute en IPv4, journalise chaque session dans /capture.
// N'ouvre jamais de connexion sortante et n'exécute jamais rien : voir internal/garde.
package main

import (
	"flag"
	"log"
	"net"
	"net/netip"
	"time"

	"github.com/CyberMind-FR/secubox-deb/secubox-sas-telnet/internal/conf"
	"github.com/CyberMind-FR/secubox-deb/secubox-sas-telnet/internal/sas"
)

func main() {
	ecoute := flag.String("ecoute", "0.0.0.0:2323", "adresse d'écoute (IPv4)")
	capture := flag.String("capture", "/capture", "dossier de capture")
	sonde := flag.String("sonde", "10.231.23.1", "adresse de la sonde de l'hôte (jamais journalisée)")
	decor := flag.String("decor", "auto", "décor : nom de la bibliothèque, rotation ou auto")
	exclus := flag.String("exclus", "", "décors jamais tirés (liste séparée par des virgules)")
	smax := flag.Int("sessions-max", 32, "sessions simultanées")
	spar := flag.Int("sessions-par-source", 2, "sessions simultanées par source")
	duree := flag.Int("duree-max", 300, "durée maximale d'une session (s)")
	inact := flag.Int("inactivite", 60, "inactivité maximale (s)")
	cmax := flag.Int("commandes-max", 500, "commandes par session")
	ecouteSSH := flag.String("ssh-ecoute", "", "adresse d'écoute du faux SSH (IPv4, vide = coupé, #4509)")
	cles := flag.String("cles", "/cle", "dossier des clés d'hôte DU LEURRE (générées au premier démarrage)")
	banzai := flag.Bool("banzai", false, "banzaï : identifiants courants au premier essai, décors tirés au hasard")
	flag.Parse()

	// Les bornes passent par l'analyseur de configuration : une valeur hors bornes garde le défaut sûr.
	texte := "decor = \"" + *decor + "\"\n" + "decors_exclus = \"" + *exclus + "\"\n" +
		"sessions_max = " + itoa(*smax) + "\nsessions_par_source = " + itoa(*spar) + "\n" +
		"duree_max_s = " + itoa(*duree) + "\ninactivite_s = " + itoa(*inact) + "\ncommandes_max = " + itoa(*cmax) + "\n"
	if *banzai {
		texte += "mode = \"banzai\"\n"
	}
	c, av := conf.Analyser(texte)
	for _, a := range av {
		log.Printf("sbx-sas-telnetd: %s", a)
	}
	sd, _ := netip.ParseAddr(*sonde)
	s := sas.Nouveau(c, *capture, sd)
	if *ecouteSSH != "" {
		servirSSH(s, *ecouteSSH, *cles)
	}
	ln, err := net.Listen("tcp4", *ecoute)
	if err != nil {
		log.Fatalf("sbx-sas-telnetd: écoute %s : %v", *ecoute, err)
	}
	log.Printf("sbx-sas-telnetd: écoute %s, décor %s, arrière-plan %s", *ecoute, c.Decor, c.ArrierePlan)
	for {
		cn, err := ln.Accept()
		if err != nil {
			time.Sleep(100 * time.Millisecond)
			continue
		}
		go s.Servir(cn)
	}
}

// servirSSH : le faux SSH tourne à côté du telnet ; une clé illisible le coupe sans toucher au telnet.
func servirSSH(s *sas.Serveur, ecoute, dossier string) {
	cles, err := sas.ChargerCles(dossier)
	if err != nil {
		log.Printf("sbx-sas-telnetd: ssh coupé, clés d'hôte du leurre : %v", err)
		return
	}
	ln, err := net.Listen("tcp4", ecoute)
	if err != nil {
		log.Printf("sbx-sas-telnetd: ssh coupé, écoute %s : %v", ecoute, err)
		return
	}
	log.Printf("sbx-sas-telnetd: ssh écoute %s", ecoute)
	go func() {
		for {
			cn, err := ln.Accept()
			if err != nil {
				time.Sleep(100 * time.Millisecond)
				continue
			}
			go s.ServirSSH(cn, cles)
		}
	}()
}

func itoa(n int) string {
	if n < 0 || n > 1_000_000 {
		return "-1"
	}
	b := []byte{}
	for {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
		if n == 0 {
			return string(b)
		}
	}
}
