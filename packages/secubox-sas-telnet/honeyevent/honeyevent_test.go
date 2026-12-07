// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

// Tests HoneyEvent v1 (#4570). Les vecteurs sont PARTAGÉS avec le jumeau Python : mêmes entrées, mêmes octets
// attendus. Adresses de documentation seulement (192.0.2.x, 198.51.100.x, 203.0.113.x, 2001:db8::/32) ; aucune
// donnée relevée sur une box.
package honeyevent

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

var dossierVecteurs = filepath.Join("..", "..", "secubox-sas-analyse", "tests", "honeyevent")

func lireFichier(t *testing.T, nom string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dossierVecteurs, nom))
	if err != nil {
		t.Skipf("vecteurs partagés absents (%v) : test lancé hors du dépôt", err)
	}
	return b
}

func lignes(b []byte) [][]byte {
	var out [][]byte
	for _, l := range bytes.Split(b, []byte("\n")) {
		if len(l) > 0 {
			out = append(out, l)
		}
	}
	return out
}

func comparer(t *testing.T, nom string, evs []map[string]any) {
	t.Helper()
	attendu := lignes(lireFichier(t, nom))
	if len(evs) != len(attendu) {
		t.Fatalf("%s : %d événements, %d attendus", nom, len(evs), len(attendu))
	}
	for i, ev := range evs {
		if e := Valider(ev); len(e) > 0 {
			t.Errorf("%s #%d non conforme : %v", nom, i, e)
		}
		b, err := Canonique(ev)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(b, attendu[i]) {
			t.Errorf("%s #%d diffère du jumeau Python :\n go : %s\n py : %s", nom, i, b, attendu[i])
		}
	}
	if e := VerifierChaine(evs); len(e) > 0 {
		t.Errorf("%s : chaîne %v", nom, e)
	}
}

func TestAdaptateurSasTelnet(t *testing.T) {
	comparer(t, "sas-telnet.attendu.jsonl", DepuisSasJSONL(lignes(lireFichier(t, "sas-telnet.jsonl")), "gk2"))
}

func TestAdaptateurSasSSH(t *testing.T) {
	evs := DepuisSasJSONL(lignes(lireFichier(t, "sas-ssh.jsonl")), "gk2")
	comparer(t, "sas-ssh.attendu.jsonl", evs)
	if evs[0]["capteur"].(map[string]any)["protocole"] != "ssh" || evs[0]["type"] != "connexion" {
		t.Fatalf("protocole SSH non reporté : %v", evs[0])
	}
}

// Lignes forgées : champs énormes, types faux, contrôles, UTF-8 invalide, demi-codet ; mêmes octets qu'en Python.
func TestAdaptateurHostile(t *testing.T) {
	evs := DepuisSasJSONL(lignes(lireFichier(t, "sas-hostile.jsonl")), "site/invalide")
	comparer(t, "sas-hostile.attendu.jsonl", evs)
	for _, ev := range evs {
		if b, _ := Canonique(ev); len(b) > TailleMax {
			t.Fatalf("événement de %d octets", len(b))
		}
	}
}

func TestAdaptateurAuthwatch(t *testing.T) {
	var evs []map[string]any
	for _, l := range lignes(lireFichier(t, "authwatch.log")) {
		evs = append(evs, DepuisAuthwatch(l, "gk2")...)
	}
	comparer(t, "authwatch.attendu.jsonl", evs)
	if p := evs[0]["capteur"].(map[string]any)["port"]; p != 3306 {
		t.Fatalf("port tiré du détail : %v", p)
	}
}

func TestAdaptateurPreuve(t *testing.T) {
	comparer(t, "preuve.attendu.jsonl", DepuisPreuve(lireFichier(t, "preuve.json"), "gk2", "telnet"))
}

// L'empreinte d'origine de la ligne qui porte l'EVID est le maillon 1 de la chaîne #4463 (evid_empreinte).
func TestOrigineEgaleMaillonEvid(t *testing.T) {
	brutes := lignes(lireFichier(t, "sas-telnet.jsonl"))
	evs := DepuisSasJSONL(brutes, "gk2")
	for _, ev := range evs {
		if ev["evid"] != nil {
			if ev["origine"].(map[string]any)["empreinte"] != empreinteBrute(brutes[3]) {
				t.Fatal("origine.empreinte ≠ sha256 de la ligne brute portant l'EVID")
			}
			return
		}
	}
	t.Fatal("aucun EVID repris")
}

// Les vecteurs attendus, relus par Lire (nombres en json.Number), restent conformes et rendent les mêmes octets.
func TestRelectureStable(t *testing.T) {
	for _, nom := range []string{"sas-telnet.attendu.jsonl", "sas-ssh.attendu.jsonl", "authwatch.attendu.jsonl",
		"preuve.attendu.jsonl"} {
		for _, l := range lignes(lireFichier(t, nom)) {
			ev, err := Lire(l)
			if err != nil {
				t.Fatal(err)
			}
			if e := Valider(ev); len(e) > 0 {
				t.Errorf("%s : %v", nom, e)
			}
			if b, _ := Canonique(ev); !bytes.Equal(b, l) {
				t.Errorf("%s : relecture instable", nom)
			}
		}
	}
}

func evenementMinimal() map[string]any {
	return Sceller([]map[string]any{{"version": 1, "id": NouvelID(), "t": "2026-12-07T08:00:00Z",
		"capteur": map[string]any{"nom": "sas-telnet", "protocole": "telnet", "port": 23, "site": "gk2"},
		"source":  map[string]any{"ip": "192.0.2.1", "port": 40000}, "session": "s1", "type": "connexion",
		"donnees": map[string]any{}}})[0]
}

func TestRefus(t *testing.T) {
	cas := map[string]func(m map[string]any){
		"type hors vocabulaire":      func(m map[string]any) { m["type"] = "exec" },
		"clé inconnue":               func(m map[string]any) { m["extra"] = 1 },
		"horodatage local":           func(m map[string]any) { m["t"] = "2026-12-07T09:00:00+01:00" },
		"source manquante":           func(m map[string]any) { delete(m, "source") },
		"ip zonée":                   func(m map[string]any) { m["source"] = map[string]any{"ip": "fe80::1%eth0"} },
		"contrôle dans une chaîne":   func(m map[string]any) { m["donnees"] = map[string]any{"decor": "a\x1bb"} },
		"U+2028":                     func(m map[string]any) { m["donnees"] = map[string]any{"decor": "a b"} },
		"donnée hors vocabulaire":    func(m map[string]any) { m["donnees"] = map[string]any{"shell": "x"} },
		"borne en octets":            func(m map[string]any) { m["donnees"] = map[string]any{"decor": strings.Repeat("é", 33)} },
		"empreinte falsifiée":        func(m map[string]any) { m["session"] = "s2" },
		"version 2":                  func(m map[string]any) { m["version"] = 2 },
		"evid mal formé":             func(m map[string]any) { m["evid"] = "EVID-1" },
		"commande sans commande":     func(m map[string]any) { m["type"] = "commande" },
		"port hors bornes":           func(m map[string]any) { m["capteur"].(map[string]any)["port"] = 70000 },
		"nombre non entier relu":     func(m map[string]any) { m["version"] = json.Number("1.0") },
		"session avec barre oblique": func(m map[string]any) { m["session"] = "../x" },
	}
	noms := make([]string, 0, len(cas))
	for n := range cas {
		noms = append(noms, n)
	}
	sort.Strings(noms)
	for _, n := range noms {
		ev := evenementMinimal()
		if e := Valider(ev); len(e) > 0 {
			t.Fatalf("minimal non conforme : %v", e)
		}
		cas[n](ev)
		if len(Valider(ev)) == 0 {
			t.Errorf("%s : accepté", n)
		}
	}
}

func TestTailleMax(t *testing.T) {
	ev := evenementMinimal()
	ev["type"] = "commande"
	ioc := []any{}
	for i := 0; i < IoCMax; i++ {
		ioc = append(ioc, map[string]any{"genre": "url", "valeur": strings.Repeat("u", 512)})
	}
	ev["donnees"] = map[string]any{"commande": strings.Repeat("c", 4096), "reponse": strings.Repeat("r", 2048), "ioc": ioc}
	Sceller([]map[string]any{ev})
	if e := Valider(ev); len(e) != 1 || !strings.Contains(e[0], "16384") {
		t.Fatalf("taille non bornée : %v", e)
	}
}

func TestAssainir(t *testing.T) {
	if g := Assainir("a\x07b \xffc", 64); g != "a\\x07b\\x2028�c" {
		t.Fatalf("échappement : %q", g)
	}
	g := Assainir(strings.Repeat("é", 10), 9) // 20 octets → 3 « é » (6 o) + « … » (3 o)
	if g != "ééé…" || len(g) > 9 {
		t.Fatalf("troncature : %q", g)
	}
	if Assainir("court", 5) != "court" {
		t.Fatal("chaîne à la borne exacte tronquée")
	}
}

// Le schéma JSON publié et la bibliothèque annoncent le même vocabulaire.
func TestSchemaCoherent(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "secubox-sas-analyse", "schema", "honeyevent-1.schema.json"))
	if err != nil {
		t.Skip("schéma absent : test lancé hors du dépôt")
	}
	var s struct {
		Properties struct {
			Type struct {
				Enum []string `json:"enum"`
			} `json:"type"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	if strings.Join(s.Properties.Type.Enum, ",") != strings.Join(Types, ",") {
		t.Fatalf("vocabulaire divergent : schéma %v, Go %v", s.Properties.Type.Enum, Types)
	}
	for _, ty := range Types {
		if _, ok := donnees[ty]; !ok {
			t.Fatalf("type %s sans règles de données", ty)
		}
	}
}
