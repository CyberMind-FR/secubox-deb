// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package garde

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

type paquet struct {
	ImportPath string
	Dir        string
	GoFiles    []string
	Standard   bool
}

// importsInterdits : rien de ce qui part dans le conteneur ne doit pouvoir sortir ni exécuter.
var importsInterdits = []string{"os/exec", "net/http", "net/rpc", "net/smtp", "plugin", "net/http/httptrace"}

// appelsInterdits : sélecteurs refusés dans le code du dépôt compilé dans le binaire du conteneur.
var appelsInterdits = []string{"Dial", "DialTCP", "DialUDP", "DialIP", "DialUnix", "DialTimeout", "DialContext",
	"StartProcess", "ForkExec", "Exec", "Syscall", "RawSyscall", "Command", "LookupHost", "LookupIP", "ResolveTCPAddr"}

func deps(t *testing.T) []paquet {
	out, err := exec.Command("go", "list", "-deps", "-json", "../../cmd/sbx-sas-telnetd").Output()
	if err != nil {
		t.Fatalf("go list : %v", err)
	}
	var ps []paquet
	dec := json.NewDecoder(strings.NewReader(string(out)))
	for dec.More() {
		var p paquet
		if err := dec.Decode(&p); err != nil {
			t.Fatal(err)
		}
		ps = append(ps, p)
	}
	return ps
}

func TestAucunImportInterdit(t *testing.T) {
	for _, p := range deps(t) {
		for _, i := range importsInterdits {
			if p.ImportPath == i {
				t.Errorf("le binaire du conteneur dépend de %s", i)
			}
		}
	}
}

func TestAucunAppelSortantNiExecution(t *testing.T) {
	n := 0
	for _, p := range deps(t) {
		if p.Standard {
			continue
		}
		for _, f := range p.GoFiles {
			fs := token.NewFileSet()
			a, err := parser.ParseFile(fs, filepath.Join(p.Dir, f), nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			n++
			ast.Inspect(a, func(x ast.Node) bool {
				if s, ok := x.(*ast.SelectorExpr); ok {
					for _, i := range appelsInterdits {
						if s.Sel.Name == i {
							t.Errorf("%s : appel interdit %s (%s)", p.ImportPath, i, fs.Position(s.Pos()))
						}
					}
				}
				return true
			})
		}
	}
	if n == 0 {
		t.Fatal("aucun fichier analysé")
	}
}

// Garde-fou technique (M1) : aucun arrière-plan autre que simulé n'existe dans l'arbre.
func TestSeulArrierePlanSimule(t *testing.T) {
	ents, _ := filepath.Glob("../arriereplan/*")
	for _, e := range ents {
		b := filepath.Base(e)
		if b != "simule" && b != "arriereplan.go" && !strings.HasSuffix(b, "_test.go") {
			t.Errorf("arrière-plan inattendu : %s (décision explicite du propriétaire requise)", b)
		}
	}
	for _, p := range deps(t) {
		low := strings.ToLower(p.ImportPath)
		if strings.Contains(low, "reel") || strings.Contains(low, "hybride") {
			t.Errorf("paquet interdit dans le binaire : %s", p.ImportPath)
		}
	}
}
