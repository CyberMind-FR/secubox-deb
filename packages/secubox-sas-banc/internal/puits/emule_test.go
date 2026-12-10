// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package puits

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

const (
	idEmule = "p-emule"
	pasTest = 20 * time.Millisecond
)

func bancEmule(t *testing.T) *banc {
	t.Helper()
	return nouveauBancAvec(t, idEmule, func(b *banc) {
		b.p.CanalC2 = portLibre(t)
		b.p.Garde = boucleLocaleAdmise
		b.p.OrigDst = func(net.Conn) (netip.AddrPort, error) { return netip.MustParseAddrPort("8.8.4.4:9111"), nil }
		b.p.InjectionPas = pasTest
		os.WriteFile(filepath.Join(b.p.Run, FichierReglageC2), []byte(`{"reponse":"rien"}`), 0o644)
	})
}

func poserInjection(t *testing.T, chemin, passage string, octets []byte) {
	t.Helper()
	x, _ := json.Marshal(map[string]string{"passage": passage, "commande_id": "udp_0123",
		"octets_b64": base64.StdEncoding.EncodeToString(octets)})
	if err := os.WriteFile(chemin, x, 0o640); err != nil {
		t.Fatal(err)
	}
}

// victime : connexion au canal qui s'annonce puis lit ce que le « C2 » lui envoie pendant `duree`.
func victime(t *testing.T, b *banc, duree time.Duration, pendant func()) []byte {
	return victimeAttend(t, b, duree, 0, pendant)
}

// victimeAttend : lit jusqu'à `attendu` octets (0 = jusqu'au délai), puis lit encore 10 pas (un double envoi se verrait).
func victimeAttend(t *testing.T, b *banc, duree time.Duration, attendu int, pendant func()) []byte {
	t.Helper()
	c, err := net.Dial("tcp4", b.p.Lies["canal-c2"].String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte("BOT-ENREGISTRE\n"))
	time.Sleep(50 * time.Millisecond)
	if pendant != nil {
		pendant()
	}
	c.SetReadDeadline(time.Now().Add(duree))
	if attendu == 0 {
		x, _ := io.ReadAll(c)
		return x
	}
	x := make([]byte, attendu)
	n, _ := io.ReadFull(c, x)
	c.SetReadDeadline(time.Now().Add(10 * pasTest))
	reste, _ := io.ReadAll(c)
	return append(x[:n], reste...)
}

func segmentsEmules(t *testing.T, b *banc) [][]byte {
	t.Helper()
	l := attendreLignes(t, b.p, idEmule, 1)[0]
	var out [][]byte
	for _, s := range lireEchange(t, b, idEmule, l).Segments {
		if s.Origine == OrigineEmule {
			if s.Sens != "envoye" {
				t.Fatalf("segment emule dans le mauvais sens : %+v", s)
			}
			out = append(out, s.Donnees)
		}
	}
	return out
}

func TestEmuleEnvoyeeUneFoisOrigineEmule(t *testing.T) {
	b := bancEmule(t)
	chemin := filepath.Join(b.p.Run, FichierInjection)
	recu := victimeAttend(t, b, 5*time.Second, len("udp 192.0.2.5\n"),
		func() { poserInjection(t, chemin, idEmule, []byte("udp 192.0.2.5\n")) })
	if string(recu) != "udp 192.0.2.5\n" {
		t.Fatalf("la victime doit recevoir la commande une seule fois : %q", recu)
	}
	if _, err := os.Lstat(chemin); !os.IsNotExist(err) {
		t.Fatal("requête consommée : elle doit être retirée")
	}
	s := segmentsEmules(t, b)
	if len(s) != 1 || string(s[0]) != "udp 192.0.2.5\n" {
		t.Fatalf("un seul segment ⬇️ d'origine emule attendu : %q", s)
	}
}

func TestEmuleAutrePassageRefusee(t *testing.T) {
	b := bancEmule(t)
	chemin := filepath.Join(b.p.Run, FichierInjection)
	recu := victime(t, b, 300*time.Millisecond, func() { poserInjection(t, chemin, "p-autre", []byte("udp\n")) })
	if len(recu) != 0 {
		t.Fatalf("rien ne doit partir pour un autre passage : %q", recu)
	}
	if _, err := os.Lstat(chemin); !os.IsNotExist(err) {
		t.Fatal("requête d'un autre passage : retirée")
	}
	if s := segmentsEmules(t, b); len(s) != 0 {
		t.Fatalf("aucun segment emule : %q", s)
	}
}

func TestEmuleMalformeeOuTropGrosseRefusee(t *testing.T) {
	for _, contenu := range [][]byte{[]byte("{pas du json"), make([]byte, InjectionOctetsMax+1)} {
		b := bancEmule(t)
		chemin := filepath.Join(b.p.Run, FichierInjection)
		recu := victime(t, b, 300*time.Millisecond, func() { os.WriteFile(chemin, contenu, 0o640) })
		if len(recu) != 0 {
			t.Fatalf("rien ne doit partir : %q", recu)
		}
		if _, err := os.Lstat(chemin); !os.IsNotExist(err) {
			t.Fatal("requête refusée : retirée")
		}
		if s := segmentsEmules(t, b); len(s) != 0 {
			t.Fatalf("aucun segment emule : %q", s)
		}
	}
}

func TestEmuleLienSymboliqueRefuse(t *testing.T) {
	b := bancEmule(t)
	chemin := filepath.Join(b.p.Run, FichierInjection)
	cible := filepath.Join(t.TempDir(), "vraie.json")
	poserInjection(t, cible, idEmule, []byte("udp\n"))
	recu := victime(t, b, 300*time.Millisecond, func() {
		if err := os.Symlink(cible, chemin); err != nil {
			t.Fatal(err)
		}
	})
	if len(recu) != 0 {
		t.Fatalf("un lien n'est jamais suivi : %q", recu)
	}
	if _, err := os.Lstat(chemin); !os.IsNotExist(err) {
		t.Fatal("le lien doit être retiré")
	}
	if _, err := os.Stat(cible); err != nil {
		t.Fatal("la cible du lien ne doit pas être touchée")
	}
	if s := segmentsEmules(t, b); len(s) != 0 {
		t.Fatalf("aucun segment emule : %q", s)
	}
}

func TestEmuleSansConnexionRienEnvoyeRequeteGardee(t *testing.T) {
	b := bancEmule(t)
	chemin := filepath.Join(b.p.Run, FichierInjection)
	poserInjection(t, chemin, idEmule, []byte("udp\n"))
	time.Sleep(10 * pasTest)
	if _, err := os.Lstat(chemin); err != nil {
		t.Fatal("sans connexion du canal, la requête reste (DeviceLab la retire en fin de passage)")
	}
	if l := lignes(t, b.p, idEmule); len(l) != 0 {
		t.Fatalf("aucune connexion, aucun échange : %+v", l)
	}
}
