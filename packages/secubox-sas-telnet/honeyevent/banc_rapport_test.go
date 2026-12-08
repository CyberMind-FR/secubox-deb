// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

// Tests HoneyEvent banc_rapport (#4574). Mêmes fichiers que le jumeau Python
// (secubox-sas-analyse/tests/test_banc_rapport_4574.py) : schema/banc_rapport.{exemple,invalides}.json.
// Hors du dépôt (build Debian du seul paquet), les fichiers sont absents et les tests sont sautés.
package honeyevent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var dossierSchema = filepath.Join("..", "..", "secubox-sas-analyse", "schema")

func lireSchema(t *testing.T, nom string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dossierSchema, nom))
	if err != nil {
		t.Skip("fichier commun absent : test lancé hors du dépôt")
	}
	return b
}

func exemple(t *testing.T) map[string]any {
	ev, err := Lire(lireSchema(t, "banc_rapport.exemple.json"))
	if err != nil {
		t.Fatal(err)
	}
	return ev
}

func TestBancRapportValide(t *testing.T) {
	if e := Valider(exemple(t)); len(e) != 0 {
		t.Fatalf("exemple refusé : %v", e)
	}
	ev := Sceller([]map[string]any{exemple(t)})[0]
	if e := Valider(ev); len(e) != 0 {
		t.Fatalf("exemple scellé refusé : %v", e)
	}
}

type regleInvalide struct {
	Regle     string `json:"regle"`
	Chemin    []any  `json:"chemin"`
	Valeur    any    `json:"valeur"`
	Supprimer bool   `json:"supprimer"`
}

func TestBancRapportRefuse(t *testing.T) {
	var regles []regleInvalide
	d := json.NewDecoder(strings.NewReader(string(lireSchema(t, "banc_rapport.invalides.json"))))
	d.UseNumber()
	if err := d.Decode(&regles); err != nil || len(regles) < 30 {
		t.Fatalf("invalides illisibles : %v (%d)", err, len(regles))
	}
	for _, r := range regles {
		ev := exemple(t)
		var cible any = ev["donnees"]
		for i, c := range r.Chemin {
			derniere := i == len(r.Chemin)-1
			switch k := c.(type) {
			case string:
				m := cible.(map[string]any)
				if derniere {
					if r.Supprimer {
						delete(m, k)
					} else {
						m[k] = r.Valeur
					}
				} else {
					cible = m[k]
				}
			case json.Number:
				n, _ := k.Int64()
				l := cible.([]any)
				if derniere {
					l[n] = r.Valeur
				} else {
					cible = l[n]
				}
			}
		}
		if e := Valider(ev); len(e) == 0 {
			t.Errorf("règle %s : accepté à tort", r.Regle)
		}
	}
}

func TestBancRapportBornes(t *testing.T) {
	ev := exemple(t)
	dn := ev["donnees"].(map[string]any)
	f := dn["fichiers"].([]any)[0].(map[string]any)
	fl := dn["flux"].([]any)[0].(map[string]any)
	ch := dn["charges"].([]any)[0].(map[string]any)
	rep := func(m map[string]any, k string, v any) []any {
		c := copie(m)
		c[k] = v
		return []any{c}
	}
	dn["duree_s"], dn["appels"] = json.Number("120"), json.Number("0")
	dn["fichiers"] = rep(f, "chemin", "/"+strings.Repeat("a", 511))
	dn["flux"] = rep(rep(fl, "dest", strings.Repeat("d", 512))[0].(map[string]any), "port", json.Number("65535"))
	dn["charges"] = rep(ch, "url_assainie", strings.Repeat("é", 256))
	if e := Valider(ev); len(e) != 0 {
		t.Fatalf("bornes exactes refusées : %v", e)
	}
	dn["duree_s"], dn["fichiers"], dn["flux"], dn["charges"] = json.Number("0"), []any{}, []any{}, []any{}
	if e := Valider(ev); len(e) != 0 {
		t.Fatalf("rapport vide refusé : %v", e)
	}
}

// Listes de 257 éléments bâties ici (pas dans le JSON commun).
func TestBancRapportListesTropLongues(t *testing.T) {
	for _, k := range []string{"fichiers", "flux", "charges"} {
		ev := exemple(t)
		dn := ev["donnees"].(map[string]any)
		x := dn[k].([]any)[0]
		l := make([]any, 257)
		for i := range l {
			l[i] = x
		}
		dn[k] = l
		if e := Valider(ev); len(e) == 0 {
			t.Errorf("%s : 257 éléments acceptés", k)
		}
	}
}

// 256 éléments par liste, 257 refusé : testé sur le validateur de champ, l'événement entier restant borné à
// TailleMax (16 Kio), plus étroit que 3 × 256 éléments.
func TestBancRapportNombreDElements(t *testing.T) {
	dn := exemple(t)["donnees"].(map[string]any)
	for _, k := range []string{"fichiers", "flux", "charges"} {
		x := dn[k].([]any)[0]
		un := func(n int) []any {
			l := make([]any, n)
			for i := range l {
				l[i] = x
			}
			return l
		}
		if e := validerBanc(k, un(256)); len(e) != 0 {
			t.Fatalf("%s : 256 refusés : %v", k, e)
		}
		if e := validerBanc(k, un(257)); len(e) == 0 {
			t.Fatalf("%s : 257 acceptés", k)
		}
	}
}
