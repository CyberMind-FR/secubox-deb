// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package puits

import (
	"bytes"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// requeteIothunt : requête brute vers l'écouteur HTTP du puits (aucune autorisation de session posée).
func requeteIothunt(t *testing.T, b *banc, methode, chemin string, corps []byte) (int, []byte) {
	t.Helper()
	req, _ := http.NewRequest(methode, "http://"+b.p.Lies["http"].String()+chemin, bytes.NewReader(corps))
	req.Host = "203.0.113.7:8080"
	if corps == nil {
		req.Body, req.ContentLength = nil, 0
	}
	cl := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 10 * time.Second}
	r, err := cl.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	c, _ := io.ReadAll(r.Body)
	return r.StatusCode, c
}

func TestIothuntCheckinPollResultEmules(t *testing.T) {
	b := nouveauBanc(t, "p-iot")
	code, c := requeteIothunt(t, b, "GET", "/agent/checkin?token=SECRET123&agent_id=DEADbeef01&arch=mips&ver=2", nil)
	if code != 200 || string(c) != "OK 60\n" {
		t.Fatalf("checkin : %d %q", code, c)
	}
	code, c = requeteIothunt(t, b, "GET", "/agent/poll?token=SECRET123&agent_id=deadbeef01", nil)
	if code != 200 || len(c) != 0 {
		t.Fatalf("poll : %d %q", code, c)
	}
	code, c = requeteIothunt(t, b, "POST", "/agent/result?token=SECRET123&agent_id=deadbeef01&task=scan_1&rc=0",
		[]byte("uid=0(root)\n"))
	if code != 200 || len(c) != 0 {
		t.Fatalf("result : %d %q", code, c)
	}
	l := attendreLignes(t, b.p, "p-iot", 3)
	verbes := []string{"checkin", "poll", "result"}
	for i, x := range l {
		if x.Verdict != "emule" || x.Raison != "c2_iothunt_"+verbes[i] || x.Agent != "deadbeef01" {
			t.Fatalf("ligne %d : %+v", i, x)
		}
		if x.Jeton == "" || strings.Contains(x.Jeton, "SECRET") || strings.Contains(x.Dest, "SECRET") {
			t.Fatalf("jeton en clair : %+v", x)
		}
	}
	if l[0].Arch != "mips" || l[0].Ver != "2" || l[2].Task != "scan_1" || l[2].Rc == nil || *l[2].Rc != 0 {
		t.Fatalf("champs : %+v", l)
	}
	if l[2].Fichier == "" {
		t.Fatal("corps du résultat non gardé")
	}
	g, err := os.ReadFile(filepath.Join(b.p.dossier("p-iot"), l[2].Fichier))
	if err != nil || string(g) != "uid=0(root)\n" {
		t.Fatalf("corps : %q %v", g, err)
	}
	if b.sorties.Load() != 0 {
		t.Fatal("sortie réseau")
	}
}

// Jamais de tâche renvoyée, quelle que soit la requête ; champs invalides écartés ; corps borné à 64 Kio.
func TestIothuntJamaisDeTacheChampsValides(t *testing.T) {
	b := nouveauBanc(t, "p-iot2")
	code, c := requeteIothunt(t, b, "GET", "/agent/poll?agent_id=00ff&task=%23TASK", nil)
	if code != 200 || bytes.Contains(c, []byte("TASK")) {
		t.Fatalf("poll : %d %q", code, c)
	}
	gros := bytes.Repeat([]byte("A"), 200<<10)
	requeteIothunt(t, b, "POST", "/agent/result?agent_id=00ff&arch=MIPS;rm&rc=99999999&ver=../x", gros)
	l := attendreLignes(t, b.p, "p-iot2", 2)
	if l[0].Task != "" {
		t.Fatalf("task invalide gardé : %+v", l[0])
	}
	if l[1].Arch != "" || l[1].Ver != "" || l[1].Rc != nil || l[1].Octets != int64(len(gros)) {
		t.Fatalf("champs invalides gardés : %+v", l[1])
	}
	st, err := os.Stat(filepath.Join(b.p.dossier("p-iot2"), l[1].Fichier))
	if err != nil || st.Size() != IothuntCorpsMax {
		t.Fatalf("corps non borné : %v %v", st, err)
	}
}

// Non reconnu (agent_id absent ou non hexadécimal, autre chemin) : comportement inchangé (404 hors session).
func TestIothuntNonReconnuInchange(t *testing.T) {
	b := nouveauBanc(t, "p-iot3")
	for _, ch := range []string{"/agent/checkin?agent_id=xyz", "/agent/checkin", "/agent/install?agent_id=00", "/agent.sh"} {
		if code, _ := requeteIothunt(t, b, "GET", ch, nil); code != 404 {
			t.Fatalf("%s : %d", ch, code)
		}
	}
	for _, x := range attendreLignes(t, b.p, "p-iot3", 4) {
		if x.Verdict != "puits" || x.Raison != RaisonHorsSession {
			t.Fatalf("%+v", x)
		}
	}
}

// Désactivé par le réglage du passage (adaptateurs = false) : 404 comme avant.
func TestIothuntDesactivable(t *testing.T) {
	b := nouveauBanc(t, "p-iot4")
	os.WriteFile(filepath.Join(b.p.Run, FichierReglageC2), []byte(`{"reponse":"rien","adaptateurs":false}`), 0o644)
	if code, _ := requeteIothunt(t, b, "GET", "/agent/checkin?agent_id=00ff", nil); code != 404 {
		t.Fatalf("désactivé : %d", code)
	}
}

// Hors passage : aucune émulation (rien n'est gardé sans passage).
func TestIothuntHorsPassage(t *testing.T) {
	b := nouveauBanc(t, "")
	if code, _ := requeteIothunt(t, b, "GET", "/agent/checkin?agent_id=00ff", nil); code == 200 {
		t.Fatal("émulé hors passage")
	}
}
