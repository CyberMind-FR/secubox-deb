// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package sas

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/CyberMind-FR/secubox-deb/secubox-sas-telnet/internal/conf"
	"github.com/CyberMind-FR/secubox-deb/secubox-sas-telnet/internal/journal"
)

type tampon struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (t *tampon) Write(p []byte) (int, error) { t.mu.Lock(); defer t.mu.Unlock(); return t.b.Write(p) }
func (t *tampon) Close() error                { return nil }

// Rejouer ouvre une session locale, envoie les lignes et rend les événements capturés.
func Rejouer(t *testing.T, s *Serveur, lignes []string) []journal.Evenement {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	tp := &tampon{}
	s.Capture = "x"
	s.Ouvrir = func(string) (io.WriteCloser, error) { return tp, nil }
	s.Pause = func(time.Duration) {}
	fini := make(chan struct{})
	go func() {
		c, err := ln.Accept()
		if err == nil {
			s.Servir(c)
		}
		close(fini)
	}()
	c, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	go io.Copy(io.Discard, c)
	for _, l := range lignes {
		if _, err := c.Write([]byte(l + "\r\n")); err != nil {
			break
		}
	}
	<-fini
	c.Close()
	var ev []journal.Evenement
	sc := bufio.NewScanner(strings.NewReader(tp.b.String()))
	for sc.Scan() {
		var e journal.Evenement
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			t.Fatalf("JSONL invalide : %v", err)
		}
		ev = append(ev, e)
	}
	return ev
}

func TestSessionComplete(t *testing.T) {
	c := conf.Defaut()
	c.Inactivite = time.Second
	s := Nouveau(c, "", netip.MustParseAddr("10.231.23.1"))
	ev := Rejouer(t, s, []string{"root", "xc3511", "root", "vizxv", "root", "admin", "wget http://x/y", "exit"})
	if ev[0].Type != "debut" || ev[0].Src != "127.0.0.1" || ev[len(ev)-1].Type != "fin" {
		t.Fatalf("%+v", ev)
	}
	var accepte bool
	var cmd int
	for _, e := range ev {
		accepte = accepte || e.Accepte
		if e.Type == "commande" {
			cmd++
		}
	}
	if !accepte || cmd < 2 || ev[len(ev)-1].Motif != "sortie" {
		t.Fatalf("accepte=%v cmd=%d %+v", accepte, cmd, ev[len(ev)-1])
	}
}

func TestPlafondParSource(t *testing.T) {
	s := Nouveau(conf.Defaut(), "", netip.Addr{})
	a := netip.MustParseAddr("192.0.2.1")
	if !s.prendre(a) || !s.prendre(a) || s.prendre(a) {
		t.Fatal("plafond par source non tenu")
	}
	s.rendre(a)
	if !s.prendre(a) {
		t.Fatal("place non rendue")
	}
}

func TestBanzaiPremierEssai(t *testing.T) {
	c := conf.Defaut()
	c.Inactivite = time.Second
	c.Mode = conf.ModeBanzai
	for i := 0; i < 5; i++ { // seuil tiré au hasard hors banzaï : en banzaï, toujours au premier couple courant
		s := Nouveau(c, "", netip.MustParseAddr("10.231.23.1"))
		ev := Rejouer(t, s, []string{"root", "xc3511", "exit"})
		var logins []journal.Evenement
		for _, e := range ev {
			if e.Type == "login" {
				logins = append(logins, e)
			}
		}
		if len(logins) != 1 || !logins[0].Accepte {
			t.Fatalf("%+v", logins)
		}
	}
	s := Nouveau(c, "", netip.MustParseAddr("10.231.23.1"))
	ev := Rejouer(t, s, []string{"zz", "pas-courant", "exit"})
	for _, e := range ev {
		if e.Type == "login" && e.Accepte && s.essais[netip.MustParseAddr("127.0.0.1")].seuil > 1 {
			t.Fatal("couple non courant accepté avant le seuil")
		}
	}
}
