// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package puits

import (
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func ecrireScenario(t *testing.T, b *banc, nom string, segs []segScript, incomplet bool) {
	t.Helper()
	x, err := json.Marshal(scenario{Format: FormatScenario, Incomplet: incomplet, Segments: segs})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(b.p.Etat, filepath.Dir(nom)), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(b.p.Etat, nom), x, 0o640); err != nil {
		t.Fatal(err)
	}
}

func segsDeBase() []segScript {
	return []segScript{
		{Sens: SensHaut, Donnees: []byte("REGISTER "), Repere: "prefixe"},
		{Sens: SensBas, Donnees: []byte("OK\n")},
		{Sens: SensHaut, Donnees: []byte("PING"), Octets: 5, Repere: "longueur"},
		{Sens: SensBas, Donnees: []byte("PONG\n"), DelaiMs: 30},
	}
}

func lireN(t *testing.T, c net.Conn, n int) string {
	t.Helper()
	buf := make([]byte, n)
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatalf("lecture de %d octets : %v", n, err)
	}
	return string(buf)
}

func TestScriptRejoueSegmentsDansLOrdre(t *testing.T) {
	b := bancCanal(t, "p-script", `{"reponse":"script","script":"scenarios/m/e.json"}`, nil)
	ecrireScenario(t, b, "scenarios/m/e.json", segsDeBase(), false)
	c, err := net.Dial("tcp4", b.p.Lies["canal-c2"].String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte("REGISTER bot-4242\n")) // identifiant variable : préfixe seulement
	if g := lireN(t, c, 3); g != "OK\n" {
		t.Fatalf("premier segment %q", g)
	}
	time.Sleep(200 * time.Millisecond) // sépare les deux messages (coalescence)
	c.Write([]byte("PING\n"))          // 5 octets : longueur attendue
	if g := lireN(t, c, 5); g != "PONG\n" {
		t.Fatalf("second segment %q", g)
	}
	c.(*net.TCPConn).CloseWrite()
	io.Copy(io.Discard, c)
	e := lireEchange(t, b, "p-script", attendreLignes(t, b.p, "p-script", 1)[0])
	if e.Reponse != ReponseScript || len(e.Notes) != 0 {
		t.Fatalf("%+v", e)
	}
	for _, g := range e.Segments {
		if (g.Sens == "envoye") != (g.Origine == OrigineScript) {
			t.Fatalf("origine du segment rejoué : %+v", g)
		}
	}
}

func TestScriptDivergenceContinueAuDelai(t *testing.T) {
	b := bancCanal(t, "p-div", `{"reponse":"script","script":"scenarios/m/e.json"}`, nil)
	ecrireScenario(t, b, "scenarios/m/e.json", segsDeBase(), false)
	c, err := net.Dial("tcp4", b.p.Lies["canal-c2"].String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte("TOTALEMENT AUTRE CHOSE\n")) // repère ⬆️ non reconnu
	// le dialogue poursuit : ⬇️ « OK » puis, après son délai, « PONG » (le ⬆️ PING sera lui aussi sauté).
	if g := lireN(t, c, 3); g != "OK\n" {
		t.Fatalf("poursuite au délai : %q", g)
	}
	c.(*net.TCPConn).CloseWrite()
	io.Copy(io.Discard, c)
	e := lireEchange(t, b, "p-div", attendreLignes(t, b.p, "p-div", 1)[0])
	trouve := false
	for _, n := range e.Notes {
		trouve = trouve || strings.HasPrefix(n, "divergence")
	}
	if !trouve {
		t.Fatalf("pas de note divergence : %+v", e.Notes)
	}
}

func TestScriptFichierAbsentRepondRien(t *testing.T) {
	b := bancCanal(t, "p-abs", `{"reponse":"script","script":"scenarios/m/absent.json"}`, nil)
	rep := envoyer(t, b.p.Lies["canal-c2"].String(), []byte("REGISTER x\n"))
	if len(rep) != 0 {
		t.Fatalf("réponse inattendue %q", rep)
	}
	e := lireEchange(t, b, "p-abs", attendreLignes(t, b.p, "p-abs", 1)[0])
	if e.Reponse != ReponseRien {
		t.Fatalf("repli attendu sur rien : %+v", e)
	}
}

func TestScriptLienSymboliqueRefuse(t *testing.T) {
	b := bancCanal(t, "p-lien", `{"reponse":"script","script":"scenarios/m/lien.json"}`, nil)
	ecrireScenario(t, b, "scenarios/m/vrai.json", segsDeBase(), false)
	if err := os.Symlink(filepath.Join(b.p.Etat, "scenarios/m/vrai.json"), filepath.Join(b.p.Etat, "scenarios/m/lien.json")); err != nil {
		t.Fatal(err)
	}
	if rep := envoyer(t, b.p.Lies["canal-c2"].String(), []byte("REGISTER x\n")); len(rep) != 0 {
		t.Fatalf("lien suivi : %q", rep)
	}
	// répertoire intermédiaire lien, et chemins évadés : refusés aussi.
	os.Symlink(filepath.Join(b.p.Etat, "scenarios/m"), filepath.Join(b.p.Etat, "scenarios/l"))
	for _, ch := range []string{"scenarios/l/vrai.json", "../x.json", "/etc/passwd", "scenarios/../scenarios/m/vrai.json"} {
		if sc := b.p.chargerScenario(ch); sc != nil {
			t.Fatalf("chemin %q accepté", ch)
		}
	}
	if sc := b.p.chargerScenario("scenarios/m/vrai.json"); sc == nil {
		t.Fatal("chemin légitime refusé")
	}
}

func TestScriptIncompletLeDit(t *testing.T) {
	sc := &scenario{Format: FormatScenario, Incomplet: true, Segments: segsDeBase()[:2]}
	if r := rejouerScript(sc, []byte("REGISTER a"), 0); string(r) != "OK\n" {
		t.Fatalf("%q", r)
	}
	if r := rejouerScript(sc, []byte("autre"), 1); r != nil {
		t.Fatalf("%q", r)
	}
	if len(sc.notes) == 0 || sc.notes[len(sc.notes)-1] != "incomplet" {
		t.Fatalf("notes %v", sc.notes)
	}
}

func TestScriptRefuseScenarioInvalide(t *testing.T) {
	b := nouveauBancAvec(t, "", nil)
	cas := map[string][]segScript{
		"prefixe vide":       {{Sens: SensHaut, Repere: "prefixe"}},
		"prefixe defaut":     {{Sens: SensHaut}},
		"longueur zero":      {{Sens: SensHaut, Repere: "longueur", Donnees: []byte("x")}},
		"repere inconnu":     {{Sens: SensHaut, Repere: "longeur", Octets: 3, Donnees: []byte("x")}},
		"sens inconnu":       {{Sens: "haut ", Donnees: []byte("x")}},
		"sens vide":          {{Donnees: []byte("x")}},
		"delai negatif":      {{Sens: SensBas, DelaiMs: -1}},
		"un seul bon, un KO": {{Sens: SensHaut, Donnees: []byte("x")}, {Sens: SensHaut}},
	}
	for nom, segs := range cas {
		ecrireScenario(t, b, "scenarios/m/"+strings.ReplaceAll(nom, " ", "_")+".json", segs, false)
		if b.p.chargerScenario("scenarios/m/"+strings.ReplaceAll(nom, " ", "_")+".json") != nil {
			t.Errorf("%s : accepté", nom)
		}
	}
	ecrireScenario(t, b, "scenarios/m/ok.json", []segScript{{Sens: SensHaut, Donnees: []byte("x")},
		{Sens: SensHaut, Repere: "longueur", Octets: 2}, {Sens: SensBas}}, false)
	if b.p.chargerScenario("scenarios/m/ok.json") == nil {
		t.Error("scénario valide refusé")
	}
}

func TestScriptBanniereNonEnvoyeeAvantSonDelai(t *testing.T) {
	b := bancCanal(t, "p-ban", `{"reponse":"script","script":"scenarios/m/e.json"}`, nil)
	ecrireScenario(t, b, "scenarios/m/e.json", []segScript{
		{Sens: SensBas, Donnees: []byte("BANNIERE\n"), DelaiMs: 800},
		{Sens: SensHaut, Donnees: []byte("HI")},
		{Sens: SensBas, Donnees: []byte("OK\n")},
	}, false)
	c, err := net.Dial("tcp4", b.p.Lies["canal-c2"].String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	t0 := time.Now()
	c.Write([]byte("HI")) // la victime parle la première, avant l'échéance de la bannière
	// ordre enregistré conservé : la bannière (pas avant 800 ms) puis OK, jamais OK d'abord.
	if g := lireN(t, c, 9); g != "BANNIERE\n" || time.Since(t0) < 780*time.Millisecond {
		t.Fatalf("bannière %q à %v", g, time.Since(t0))
	}
	if g := lireN(t, c, 3); g != "OK\n" {
		t.Fatalf("%q", g)
	}
}

func TestScriptReponseEnAttenteALaFermeture(t *testing.T) {
	b := bancCanal(t, "p-att", `{"reponse":"script","script":"scenarios/m/e.json"}`, nil)
	ecrireScenario(t, b, "scenarios/m/e.json", []segScript{
		{Sens: SensHaut, Donnees: []byte("GO")},
		{Sens: SensBas, Donnees: []byte("TARD"), DelaiMs: 60000},
	}, true)
	envoyer(t, b.p.Lies["canal-c2"].String(), []byte("GO"))
	e := lireEchange(t, b, "p-att", attendreLignes(t, b.p, "p-att", 1)[0])
	if len(e.Notes) != 1 || !strings.HasPrefix(e.Notes[0], "reponses_en_attente") {
		t.Fatalf("%+v", e.Notes)
	}
}

func TestScriptReponsesConsecutivesRespectentChacuneLeurDelai(t *testing.T) {
	b := bancCanal(t, "p-cons", `{"reponse":"script","script":"scenarios/m/e.json"}`, nil)
	ecrireScenario(t, b, "scenarios/m/e.json", []segScript{
		{Sens: SensHaut, Donnees: []byte("GO")},
		{Sens: SensBas, Donnees: []byte("A"), DelaiMs: 300},
		{Sens: SensBas, Donnees: []byte("B"), DelaiMs: 300},
	}, false)
	c, err := net.Dial("tcp4", b.p.Lies["canal-c2"].String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte("GO"))
	t0 := time.Now()
	if g := lireN(t, c, 1); g != "A" || time.Since(t0) < 280*time.Millisecond {
		t.Fatalf("A %q à %v", g, time.Since(t0))
	}
	if g := lireN(t, c, 1); g != "B" || time.Since(t0) < 580*time.Millisecond {
		t.Fatalf("B %q à %v", g, time.Since(t0))
	}
}

// premierBas : octets du premier ⬇️ du jeu choisi au chargement.
func premierBas(sc *scenario) string {
	for _, g := range sc.Segments {
		if g.Sens == SensBas {
			return string(g.Donnees)
		}
	}
	return ""
}

func TestScriptConnexionsParRang(t *testing.T) {
	b := bancCanal(t, "p-rang", `{"reponse":"script","script":"scenarios/m/r.json"}`, nil)
	jeu := func(x string) []segScript {
		return []segScript{{Sens: SensHaut, Repere: "prefixe", Donnees: []byte("HELO")}, {Sens: SensBas, Donnees: []byte(x)}}
	}
	x, _ := json.Marshal(scenario{Format: FormatScenario, Segments: jeu("A"),
		Connexions: []connexScript{{jeu("A")}, {jeu("B")}, {jeu("C")}}})
	os.MkdirAll(filepath.Join(b.p.Etat, "scenarios/m"), 0o755)
	if err := os.WriteFile(filepath.Join(b.p.Etat, "scenarios/m/r.json"), x, 0o640); err != nil {
		t.Fatal(err)
	}
	for k, attendu := range []string{"A", "B", "C", "C", "C"} { // k = 0, 1, … puis au-delà : la dernière
		sc := b.p.chargerScenario("scenarios/m/r.json")
		if sc == nil || premierBas(sc) != attendu {
			t.Fatalf("connexion %d : %v", k, sc)
		}
	}
	// entrée invalide dans connexions[] (même non rejouée) : tout le scénario refusé.
	x, _ = json.Marshal(scenario{Format: FormatScenario, Segments: jeu("A"),
		Connexions: []connexScript{{jeu("A")}, {[]segScript{{Sens: SensHaut, Repere: "prefixe"}}}}})
	os.WriteFile(filepath.Join(b.p.Etat, "scenarios/m/inv.json"), x, 0o640)
	if b.p.chargerScenario("scenarios/m/inv.json") != nil {
		t.Fatal("connexion invalide acceptée")
	}
}

// Sans connexions[] : segments rejoués à chaque connexion (comportement d'avant).
func TestScriptSansConnexionsRejoueSegments(t *testing.T) {
	b := bancCanal(t, "p-seul", `{"reponse":"script","script":"scenarios/m/e.json"}`, nil)
	ecrireScenario(t, b, "scenarios/m/e.json", segsDeBase(), false)
	a, c := b.p.chargerScenario("scenarios/m/e.json"), b.p.chargerScenario("scenarios/m/e.json")
	if a == nil || c == nil || premierBas(a) != premierBas(c) || premierBas(a) == "" {
		t.Fatal("segments non rejoués à l'identique")
	}
}

// Fixture produite par devicelab.scenario.construire (test_fixture_go_a_jour) : le VRAI chargeur l'accepte.
func TestScriptFixturePython(t *testing.T) {
	b := bancCanal(t, "p-fix", `{"reponse":"script","script":"scenarios/m/py.json"}`, nil)
	x, err := os.ReadFile("testdata/scenario-python.json")
	if err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(filepath.Join(b.p.Etat, "scenarios/m"), 0o755)
	os.WriteFile(filepath.Join(b.p.Etat, "scenarios/m/py.json"), x, 0o640)
	for k, attendu := range []string{"WELCOME\n", "B2\n", "C3\n", "C3\n"} {
		sc := b.p.chargerScenario("scenarios/m/py.json")
		if sc == nil || premierBas(sc) != attendu || len(sc.Segments) == 0 {
			t.Fatalf("connexion %d : %v", k, sc)
		}
	}
}
