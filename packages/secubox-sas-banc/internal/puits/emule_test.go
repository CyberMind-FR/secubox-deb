// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package puits

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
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
	idEmule  = "20261210140000-0123abcd"
	cmdEmule = "udp_0123"
	pasTest  = 20 * time.Millisecond
)

// bancEmule : canal C2 en mode 3 (canal_tenu), répertoire root des autorisations avec l'armement du passage.
func bancEmule(t *testing.T, reglage string) *banc {
	t.Helper()
	return nouveauBancAvec(t, idEmule, func(b *banc) {
		b.p.CanalC2 = portLibre(t)
		b.p.Garde = boucleLocaleAdmise
		b.p.OrigDst = func(net.Conn) (netip.AddrPort, error) { return netip.MustParseAddrPort("8.8.4.4:9111"), nil }
		b.p.InjectionPas = pasTest
		b.p.C2Autorise = t.TempDir()
		os.WriteFile(filepath.Join(b.p.C2Autorise, "c2-canal-"+idEmule+".json"),
			[]byte(`{"passage":"`+idEmule+`","destination":"8.8.4.4:9111","mode":"canal"}`), 0o640)
		os.WriteFile(filepath.Join(b.p.Run, FichierReglageC2), []byte(reglage), 0o644)
	})
}

const reglageTenu = `{"reponse":"rien","canal_tenu":true}`

func sha(x []byte) string { h := sha256.Sum256(x); return hex.EncodeToString(h[:]) }

func poserInjection(t *testing.T, chemin, passage string, octets []byte) {
	t.Helper()
	x, _ := json.Marshal(map[string]string{"passage": passage, "commande_id": cmdEmule,
		"octets_b64": base64.StdEncoding.EncodeToString(octets)})
	if err := os.WriteFile(chemin, x, 0o640); err != nil {
		t.Fatal(err)
	}
}

// autoriser : ce que pose le ctl root `c2-emuler ID COMMANDE SHA256`.
func autoriser(t *testing.T, b *banc, passage, commande, empreinte string) {
	t.Helper()
	x, _ := json.Marshal(map[string]string{"passage": passage, "commande_id": commande, "sha256": empreinte})
	if err := os.WriteFile(filepath.Join(b.p.C2Autorise, "c2-emule-"+idEmule+".json"), x, 0o640); err != nil {
		t.Fatal(err)
	}
}

func victime(t *testing.T, b *banc, duree time.Duration, pendant func()) []byte {
	return victimeAttend(t, b, duree, 0, pendant)
}

// victimeAttend : lit jusqu'à `attendu` octets (0 = jusqu'au délai), puis encore 10 pas (un double envoi se verrait).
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

func absent(t *testing.T, chemin, msg string) {
	t.Helper()
	if _, err := os.Lstat(chemin); !os.IsNotExist(err) {
		t.Fatal(msg)
	}
}

func TestEmuleEnvoyeeUneFoisOrigineEmule(t *testing.T) {
	b := bancEmule(t, reglageTenu)
	chemin := filepath.Join(b.p.Run, FichierInjection)
	cmd := []byte("udp 192.0.2.5\n")
	recu := victimeAttend(t, b, 5*time.Second, len(cmd), func() {
		autoriser(t, b, idEmule, cmdEmule, sha(cmd))
		poserInjection(t, chemin, idEmule, cmd)
	})
	if string(recu) != string(cmd) {
		t.Fatalf("la victime doit recevoir la commande une seule fois : %q", recu)
	}
	absent(t, chemin, "requête consommée : elle doit être retirée")
	var tem map[string]string
	x, err := os.ReadFile(filepath.Join(b.p.Run, FichierEnvoyee))
	if err != nil || json.Unmarshal(x, &tem) != nil || tem["passage"] != idEmule || tem["commande_id"] != cmdEmule ||
		tem["sha256"] != sha(cmd) {
		t.Fatalf("témoin d'envoi attendu : %s %v", x, err)
	}
	if s := segmentsEmules(t, b); len(s) != 1 || string(s[0]) != string(cmd) {
		t.Fatalf("un seul segment ⬇️ d'origine emule attendu : %q", s)
	}
}

func TestEmuleAutorisationDejaServieRefusee(t *testing.T) {
	b := bancEmule(t, reglageTenu)
	chemin := filepath.Join(b.p.Run, FichierInjection)
	cmd := []byte("udp\n")
	recu := victimeAttend(t, b, 5*time.Second, len(cmd), func() {
		autoriser(t, b, idEmule, cmdEmule, sha(cmd))
		poserInjection(t, chemin, idEmule, cmd)
	})
	if string(recu) != string(cmd) {
		t.Fatalf("premier envoi attendu : %q", recu)
	}
	// même autorisation root (non retirée : le puits ne le peut pas), même requête rejouée par l'API : refus.
	recu = victime(t, b, 300*time.Millisecond, func() { poserInjection(t, chemin, idEmule, cmd) })
	if len(recu) != 0 {
		t.Fatalf("une autorisation n'est servie qu'une fois : %q", recu)
	}
	absent(t, chemin, "requête rejouée : retirée")
}

func TestEmuleRefusSansAutorisationValide(t *testing.T) {
	cmd := []byte("udp\n")
	cas := map[string]func(*banc){
		"absente":          func(*banc) {},
		"empreinte":        func(b *banc) { autoriser(t, b, idEmule, cmdEmule, sha([]byte("autre\n"))) },
		"autre passage":    func(b *banc) { autoriser(t, b, "20261210140000-ffffffff", cmdEmule, sha(cmd)) },
		"autre commande":   func(b *banc) { autoriser(t, b, idEmule, "syn_0123", sha(cmd)) },
		"empreinte forme":  func(b *banc) { autoriser(t, b, idEmule, cmdEmule, "XYZ") },
		"lien":             func(b *banc) { lienAutorisation(t, b, cmd) },
		"répertoire lien":  func(b *banc) { repertoireLien(t, b, cmd) },
		"requête autre id": nil,
	}
	for nom, prep := range cas {
		t.Run(nom, func(t *testing.T) {
			b := bancEmule(t, reglageTenu)
			chemin := filepath.Join(b.p.Run, FichierInjection)
			recu := victime(t, b, 300*time.Millisecond, func() {
				if prep == nil {
					autoriser(t, b, idEmule, cmdEmule, sha(cmd))
					poserInjection(t, chemin, "20261210140000-ffffffff", cmd)
					return
				}
				prep(b)
				poserInjection(t, chemin, idEmule, cmd)
			})
			if len(recu) != 0 {
				t.Fatalf("%s : rien ne doit partir : %q", nom, recu)
			}
			absent(t, chemin, nom+" : requête retirée")
			if s := segmentsEmules(t, b); len(s) != 0 {
				t.Fatalf("aucun segment emule : %q", s)
			}
		})
	}
}

func lienAutorisation(t *testing.T, b *banc, cmd []byte) {
	vraie := filepath.Join(t.TempDir(), "vraie.json")
	x, _ := json.Marshal(map[string]string{"passage": idEmule, "commande_id": cmdEmule, "sha256": sha(cmd)})
	os.WriteFile(vraie, x, 0o640)
	if err := os.Symlink(vraie, filepath.Join(b.p.C2Autorise, "c2-emule-"+idEmule+".json")); err != nil {
		t.Fatal(err)
	}
}

func repertoireLien(t *testing.T, b *banc, cmd []byte) {
	// le répertoire réel est remplacé SUR DISQUE par un lien vers une copie qui autoriserait la commande
	vrai := filepath.Join(t.TempDir(), "vrai")
	if err := os.Rename(b.p.C2Autorise, vrai); err != nil {
		t.Fatal(err)
	}
	x, _ := json.Marshal(map[string]string{"passage": idEmule, "commande_id": cmdEmule, "sha256": sha(cmd)})
	os.WriteFile(filepath.Join(vrai, "c2-emule-"+idEmule+".json"), x, 0o640)
	if err := os.Symlink(vrai, b.p.C2Autorise); err != nil {
		t.Fatal(err)
	}
}

func TestEmuleMalformeeOuTropGrosseRefusee(t *testing.T) {
	for _, contenu := range [][]byte{[]byte("{pas du json"), make([]byte, InjectionOctetsMax+1)} {
		b := bancEmule(t, reglageTenu)
		chemin := filepath.Join(b.p.Run, FichierInjection)
		recu := victime(t, b, 300*time.Millisecond, func() { os.WriteFile(chemin, contenu, 0o640) })
		if len(recu) != 0 {
			t.Fatalf("rien ne doit partir : %q", recu)
		}
		absent(t, chemin, "requête refusée : retirée")
		if s := segmentsEmules(t, b); len(s) != 0 {
			t.Fatalf("aucun segment emule : %q", s)
		}
	}
}

func TestEmuleLienSymboliqueRefuse(t *testing.T) {
	b := bancEmule(t, reglageTenu)
	chemin := filepath.Join(b.p.Run, FichierInjection)
	cible := filepath.Join(t.TempDir(), "vraie.json")
	poserInjection(t, cible, idEmule, []byte("udp\n"))
	recu := victime(t, b, 300*time.Millisecond, func() {
		autoriser(t, b, idEmule, cmdEmule, sha([]byte("udp\n")))
		if err := os.Symlink(cible, chemin); err != nil {
			t.Fatal(err)
		}
	})
	if len(recu) != 0 {
		t.Fatalf("un lien n'est jamais suivi : %q", recu)
	}
	absent(t, chemin, "le lien doit être retiré")
	if _, err := os.Stat(cible); err != nil {
		t.Fatal("la cible du lien ne doit pas être touchée")
	}
	if s := segmentsEmules(t, b); len(s) != 0 {
		t.Fatalf("aucun segment emule : %q", s)
	}
}

func TestEmuleSansConnexionRienEnvoyeRequeteGardee(t *testing.T) {
	b := bancEmule(t, reglageTenu)
	chemin := filepath.Join(b.p.Run, FichierInjection)
	autoriser(t, b, idEmule, cmdEmule, sha([]byte("udp\n")))
	poserInjection(t, chemin, idEmule, []byte("udp\n"))
	time.Sleep(10 * pasTest)
	if _, err := os.Lstat(chemin); err != nil {
		t.Fatal("sans connexion du canal, la requête reste (DeviceLab la retire en fin de passage)")
	}
	if l := lignes(t, b.p, idEmule); len(l) != 0 {
		t.Fatalf("aucune connexion, aucun échange : %+v", l)
	}
}

func TestEmuleHorsMode3RienReleve(t *testing.T) {
	// sans canal_tenu (mode 2, rejeu) : jamais relevée, même autorisée.
	b := bancEmule(t, `{"reponse":"rien"}`)
	chemin := filepath.Join(b.p.Run, FichierInjection)
	recu := victime(t, b, 300*time.Millisecond, func() {
		autoriser(t, b, idEmule, cmdEmule, sha([]byte("udp\n")))
		poserInjection(t, chemin, idEmule, []byte("udp\n"))
	})
	if len(recu) != 0 {
		t.Fatalf("hors mode 3 : rien : %q", recu)
	}
	if _, err := os.Lstat(chemin); err != nil {
		t.Fatal("hors mode 3, la requête n'est pas relevée")
	}
	attendreLignes(t, b.p, idEmule, 1)
}

func TestCanalTenuAuDelaDeAcceptantDelai(t *testing.T) {
	old := acceptantDelai
	acceptantDelai = 300 * time.Millisecond
	t.Cleanup(func() { acceptantDelai = old })
	for _, c := range []struct {
		reglage string
		tenu    bool
	}{{reglageTenu, true}, {`{"reponse":"rien"}`, false}} {
		b := bancEmule(t, c.reglage)
		chemin := filepath.Join(b.p.Run, FichierInjection)
		cmd := []byte("udp\n")
		debut := time.Now()
		recu := victimeAttend(t, b, 3*time.Second, len(cmd), func() {
			time.Sleep(600 * time.Millisecond) // au-delà de acceptantDelai
			autoriser(t, b, idEmule, cmdEmule, sha(cmd))
			poserInjection(t, chemin, idEmule, cmd)
		})
		if c.tenu && string(recu) != string(cmd) {
			t.Fatalf("canal tenu : la commande doit arriver après acceptantDelai : %q", recu)
		}
		if !c.tenu && (len(recu) != 0 || time.Since(debut) > 2*time.Second) {
			t.Fatalf("canal non tenu : fermé à acceptantDelai : %q", recu)
		}
		attendreLignes(t, b.p, idEmule, 1)
	}
}

// I2 (#4650) : le canal tenu vient de l'armement du canal (c2-canal-<id>.json) ou d'un geste (c2-emule-<id>.json),
// jamais de l'autorisation de relais seule (c2-autorise-<id>.json, mode relais).
func TestCanalTenuSourceDesAutorisations(t *testing.T) {
	dir := t.TempDir()
	p := &Puits{C2Autorise: dir}
	reg := ReglageC2{CanalTenu: true}
	if p.canalTenu(reg, idEmule) {
		t.Fatal("aucune autorisation : canal non tenu")
	}
	os.WriteFile(filepath.Join(dir, "c2-autorise-"+idEmule+".json"), []byte(`{"mode":"relais"}`), 0o640)
	if p.canalTenu(reg, idEmule) {
		t.Fatal("autorisation de relais seule : canal non tenu")
	}
	os.WriteFile(filepath.Join(dir, "c2-canal-"+idEmule+".json"), []byte(`{"mode":"canal"}`), 0o640)
	if !p.canalTenu(reg, idEmule) {
		t.Fatal("armement du canal : canal tenu")
	}
}
