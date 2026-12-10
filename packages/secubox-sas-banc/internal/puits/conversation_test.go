// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package puits

import (
	"bufio"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// conversationSimulee : une connexion « C2 » vers 203.0.113.7:9111, réglage écrit dans <Run>/c2.json.
func conversationSimulee(t *testing.T, reglage string) (*banc, []byte, Echange, Ligne) {
	t.Helper()
	b := nouveauBancAvec(t, "p-c2", func(b *banc) {
		b.p.OrigDst = func(net.Conn) (netip.AddrPort, error) {
			return netip.MustParseAddrPort("203.0.113.7:9111"), nil
		}
		if reglage != "" {
			os.WriteFile(filepath.Join(b.p.Run, FichierReglageC2), []byte(reglage), 0o644)
		}
	})
	c, err := net.Dial("tcp4", b.p.Lies["autre-tcp"].String())
	if err != nil {
		t.Fatal(err)
	}
	c.Write([]byte("REGISTER linux arm64 4 7918 937795 full\n"))
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	rep := make([]byte, 128)
	k, _ := bufio.NewReader(c).Read(rep)
	c.Close()
	l := attendreLignes(t, b.p, "p-c2", 1)[0]
	var e Echange
	if l.Echange != "" {
		x, err := os.ReadFile(filepath.Join(b.p.Etat, "passages", "p-c2", l.Echange))
		if err != nil || json.Unmarshal(x, &e) != nil {
			t.Fatalf("échange illisible : %v", err)
		}
	}
	return b, rep[:k], e, l
}

func TestSimulateurC2Echo(t *testing.T) {
	b, rep, e, l := conversationSimulee(t, `{"reponse":"echo"}`)
	ligne := "REGISTER linux arm64 4 7918 937795 full\n"
	if string(rep) != ligne {
		t.Fatalf("écho : %q", rep)
	}
	if e.Format != FormatEchange || e.Mode != "simulateur" || e.Reponse != "echo" || e.Recus != int64(len(ligne)) ||
		e.Envoyes != int64(len(ligne)) || len(e.Segments) != 2 || e.Segments[0].Sens != "recu" ||
		e.Segments[1].Sens != "envoye" || string(e.Segments[0].Donnees) != ligne || e.Port != 9111 {
		t.Fatalf("échange : %+v", e)
	}
	if e.Segments[0].Origine != "" || e.Segments[1].Origine != OriginePuits {
		t.Fatalf("origine : ⬆️ sans origine, ⬇️ du puits attendu : %+v", e.Segments)
	}
	if l.Envoyes != int64(len(ligne)) || l.Fichier == "" || l.Dest != "203.0.113.7" {
		t.Fatalf("ligne : %+v", l)
	}
	if b.sorties.Load() != 0 {
		t.Fatal("le simulateur a composé une sortie")
	}
}

func TestSimulateurC2LigneVide(t *testing.T) {
	_, rep, e, _ := conversationSimulee(t, `{"reponse":"ligne"}`)
	if string(rep) != "\n" || e.Envoyes != 1 {
		t.Fatalf("ligne vide : %q %+v", rep, e)
	}
}

func TestSimulateurC2RienParDefaut(t *testing.T) {
	for _, r := range []string{"", `{"reponse":"autre"}`, "pas du json"} {
		_, rep, e, _ := conversationSimulee(t, r)
		if len(rep) != 0 || e.Envoyes != 0 || e.Reponse != ReponseRien || len(e.Segments) != 1 {
			t.Fatalf("%q : rien attendu, %q %+v", r, rep, e)
		}
	}
}

func TestConversationBornee(t *testing.T) {
	c := nouvelleConversation(1, "simulateur", "rien")
	gros := make([]byte, 5000)
	for i := 0; i < SegmentsMax+10; i++ {
		c.noter("recu", gros)
	}
	if len(c.e.Segments) != SegmentsMax || c.e.Omis != 10 || len(c.e.Segments[0].Donnees) != SegmentOctetsMax ||
		c.e.Recus != int64(5000*(SegmentsMax+10)) {
		t.Fatalf("bornes : %d segments, %d omis", len(c.e.Segments), c.e.Omis)
	}
}

var _ = io.EOF
