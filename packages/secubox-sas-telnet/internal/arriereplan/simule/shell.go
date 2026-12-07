// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

// Package simule : shell BusyBox SIMULÉ (#4397). AUCUNE commande n'est jamais exécutée, nulle part : chaque
// « commande » est une fonction Go qui agit sur un système de fichiers EN MÉMOIRE, neuf par session et plafonné.
//
// Les commandes de sortie (wget, curl, tftp, ftpget, nc) n'ouvrent AUCUNE connexion : l'URL, l'hôte, le port et le
// fichier demandés sont relevés comme indicateurs, puis un faux fichier de taille plausible est créé pour que le
// robot poursuive. Un script déposé par le robot puis lancé (sh x.sh, ./x.sh) est interprété à son tour, en
// simulation, avec une récursion bornée.
package simule

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/CyberMind-FR/secubox-deb/secubox-sas-telnet/internal/decor"
	"github.com/CyberMind-FR/secubox-deb/secubox-sas-telnet/internal/journal"
)

// Plafonds d'une session.
const (
	MaxFS        = 1 << 20 // octets réellement stockés
	MaxFichiers  = 256
	MaxSortie    = 64 * 1024
	MaxRecursion = 3
	MaxEtapes    = 2000 // commandes simples par ligne, scripts compris (et 1 étape par 64 Kio traités)
	MaxValeur    = 4096 // longueur d'une variable expansée
	MaxVariables = 64
)

// poserVariable : plafonnée en nombre et en longueur.
func (s *Shell) poserVariable(k, v string) {
	if len(v) > MaxValeur {
		v = v[:MaxValeur]
	}
	if _, ok := s.env[k]; !ok && len(s.env) >= MaxVariables {
		return
	}
	if len(k) <= 64 {
		s.env[k] = v
	}
}

// Resultat d'une ligne.
type Resultat struct {
	Sortie string
	IoC    []journal.IoC
	Fermer bool
}

type fichier struct {
	contenu []byte
	taille  int  // taille annoncée (faux fichiers téléchargés)
	fictif  bool // contenu non stocké
	dossier bool
	mode    string
}

// Shell : état d'une session simulée.
type Shell struct {
	Decor  string
	cwd    string
	fs     map[string]*fichier
	octets int
	ioc    []journal.IoC
	etapes int
	fermer bool
	env    map[string]string
	statut int // $? de la dernière commande
	prof   int // profondeur courante, pour $(…) et `…`
	// doc : document en ligne (heredoc) en cours de saisie (#4509), nil sinon.
	doc *docEnLigne
}

// docEnLigne : « cmd <<FIN » attend ses lignes jusqu'à FIN ; le corps devient l'entrée de cmd.
type docEnLigne struct {
	ligne, fin string
	tabs       bool
	corps      strings.Builder
	lignes     int
}

// Plafonds d'un document en ligne.
const (
	MaxDocOctets = 64 * 1024
	MaxDocLignes = 2000
	cheminDoc    = "/tmp/.sh-doc"
)

var motifDoc = regexp.MustCompile(`<<(-?)[ \t]*(['"]?)([A-Za-z_][A-Za-z0-9_]{0,31})(['"]?)`)

// Nouveau crée un shell neuf (système de fichiers neuf).
func Nouveau(nomDecor string) *Shell {
	s := &Shell{Decor: nomDecor, cwd: "/", fs: map[string]*fichier{}, env: map[string]string{"PATH": "/sbin:/usr/sbin:/bin:/usr/bin", "HOME": "/root", "SHELL": "/bin/sh", "USER": "root", "LOGNAME": "root", "PWD": "/", "TERM": "vt100"}}
	for _, d := range []string{"/", "/bin", "/sbin", "/usr", "/usr/bin", "/usr/sbin", "/tmp", "/var", "/var/tmp", "/var/run",
		"/dev", "/dev/shm", "/proc", "/mnt", "/etc", "/root", "/home", "/lib", "/mnt/mtd", "/boot", "/sys"} {
		s.fs[d] = &fichier{dossier: true, mode: "drwxr-xr-x"}
	}
	dec := decor.Lire(nomDecor)
	elf := dec.ELF()
	for _, b := range []string{"/bin/busybox", "/bin/echo", "/bin/sh", "/bin/ls", "/bin/cat"} {
		s.fs[b] = &fichier{contenu: elf, taille: 1004436, mode: "-rwxr-xr-x"}
	}
	s.fs["/etc/passwd"] = &fichier{contenu: []byte("root:x:0:0:root:/root:/bin/sh\nadmin:x:1000:1000::/home:/bin/sh\n"), mode: "-rw-r--r--"}
	s.fs["/proc/cpuinfo"] = &fichier{contenu: []byte(dec.Cpuinfo), mode: "-r--r--r--"}
	s.fs["/proc/mounts"] = &fichier{contenu: []byte("rootfs / rootfs rw 0 0\n/dev/root / squashfs ro,relatime 0 0\nproc /proc proc rw,relatime 0 0\ntmpfs /tmp tmpfs rw,relatime 0 0\ntmpfs /var tmpfs rw,relatime 0 0\ntmpfs /dev/shm tmpfs rw,relatime 0 0\n"), mode: "-r--r--r--"}
	s.fs["/proc/version"] = &fichier{contenu: []byte("Linux version 3.10.14 (root@localhost) (gcc version 4.9.4) #1 SMP PREEMPT Mon Jul 8 10:21:43 CST 2019\n"), mode: "-r--r--r--"}
	s.fs["/proc/meminfo"] = &fichier{contenu: []byte("MemTotal:          61236 kB\nMemFree:           12840 kB\n"), mode: "-r--r--r--"}
	return s
}

// Invite rend l'invite d'un BusyBox root (« > » pendant un document en ligne).
func (s *Shell) Invite() string {
	if s.doc != nil {
		return "> "
	}
	return "# "
}

// Clore termine un document en ligne laissé ouvert (fin d'un exec SSH) : son corps est tout de même capté.
func (s *Shell) Clore() Resultat {
	if s.doc == nil {
		return Resultat{}
	}
	return s.Executer(s.doc.fin)
}

// Executer joue une ligne entière. Un document en ligne (« cat >x <<EOF ») est d'abord rassemblé, borné, puis
// écrit dans le FS simulé et passé en entrée « < » : son contenu est ainsi capté comme tout fichier déposé (#4509).
func (s *Shell) Executer(ligne string) Resultat {
	s.ioc = nil
	s.etapes = 0
	if d := s.doc; d != nil {
		l := ligne
		if d.tabs {
			l = strings.TrimLeft(l, "\t")
		}
		if l != d.fin {
			d.lignes++
			if d.corps.Len()+len(ligne)+1 <= MaxDocOctets && d.lignes <= MaxDocLignes {
				d.corps.WriteString(ligne + "\n")
			}
			return Resultat{}
		}
		s.doc = nil
		s.ecrire(cheminDoc, []byte(d.corps.String()), false)
		ligne = d.ligne
	} else if m := motifDoc.FindStringSubmatchIndex(ligne); m != nil && ligne[m[4]:m[5]] == ligne[m[8]:m[9]] {
		s.doc = &docEnLigne{ligne: ligne[:m[0]] + "< " + cheminDoc + ligne[m[1]:], fin: ligne[m[6]:m[7]], tabs: m[3] > m[2]}
		return Resultat{}
	}
	sortie := s.ligne(ligne, 0)
	if len(sortie) > MaxSortie {
		sortie = sortie[:MaxSortie]
	}
	return Resultat{Sortie: strings.ReplaceAll(sortie, "\n", "\r\n"), IoC: s.ioc, Fermer: s.fermer}
}

// ── analyse de la ligne ──────────────────────────────────────────────────────────

// jeton : un mot, ou un opérateur (; && || | > >> < 2> 2>&1 &).
type jeton struct {
	op   string
	mot  string
	cite bool
}

// decouper : découpage façon sh (guillemets simples et doubles, antislash), sans aucune expansion de commande.
func decouper(l string) []jeton {
	var out []jeton
	var b strings.Builder
	enMot, cite := false, false
	fin := func() {
		if enMot {
			out = append(out, jeton{mot: b.String(), cite: cite})
			b.Reset()
			enMot, cite = false, false
		}
	}
	for i := 0; i < len(l); i++ {
		c := l[i]
		switch {
		case c == '\'':
			enMot, cite = true, true
			j := strings.IndexByte(l[i+1:], '\'')
			if j < 0 {
				b.WriteString(l[i+1:])
				i = len(l)
			} else {
				b.WriteString(l[i+1 : i+1+j])
				i += j + 1
			}
		case c == '"':
			enMot = true
			i++
			for ; i < len(l) && l[i] != '"'; i++ {
				if l[i] == '\\' && i+1 < len(l) && strings.IndexByte("\"\\$`", l[i+1]) >= 0 {
					i++
				}
				b.WriteByte(l[i])
			}
		case c == '\\' && i+1 < len(l):
			enMot = true
			i++
			b.WriteByte(l[i])
		case c == ' ' || c == '\t':
			fin()
		case c == '#' && !enMot:
			fin()
			return out
		case c == ';' || c == '|' || c == '&' || c == '>' || c == '<':
			if c == '>' && enMot && b.String() == "2" {
				b.Reset()
				enMot = false
				if strings.HasPrefix(l[i:], ">&1") {
					out = append(out, jeton{op: "2>&1"})
					i += 2
				} else {
					out = append(out, jeton{op: "2>"})
				}
				continue
			}
			fin()
			op := string(c)
			if i+1 < len(l) && (l[i:i+2] == "&&" || l[i:i+2] == "||" || l[i:i+2] == ">>") {
				op = l[i : i+2]
				i++
			}
			out = append(out, jeton{op: op})
		case c == '$' && i+1 < len(l) && l[i+1] == '(':
			enMot = true
			j := fermeture(l, i+1)
			b.WriteString(l[i:j])
			i = j - 1
		case c == '`':
			enMot = true
			j := strings.IndexByte(l[i+1:], '`')
			if j < 0 {
				b.WriteString(l[i:])
				i = len(l)
			} else {
				b.WriteString(l[i : i+j+2])
				i += j + 1
			}
		default:
			enMot = true
			b.WriteByte(c)
		}
	}
	fin()
	return out
}

type simple struct {
	args       []string
	sortieVers string
	ajout      bool
	entree     string
}

// fermeture : indice qui suit la parenthèse fermant celle ouverte en l[i] (ou len(l)).
func fermeture(l string, i int) int {
	n := 0
	for ; i < len(l); i++ {
		switch l[i] {
		case '(':
			n++
		case ')':
			if n--; n == 0 {
				return i + 1
			}
		}
	}
	return len(l)
}

func (s *Shell) ligne(l string, prof int) string {
	ancienne := s.prof
	s.prof = prof
	defer func() { s.prof = ancienne }()
	jetons := decouper(l)
	var out strings.Builder
	ok := true
	var tuyau []simple
	cur := simple{}
	lien := ";"
	lancer := func(suivant string) {
		if len(cur.args) > 0 || cur.sortieVers != "" {
			tuyau = append(tuyau, cur)
		}
		cur = simple{}
		if suivant == "|" {
			return
		}
		if len(tuyau) > 0 {
			if lien == ";" || lien == "&" || (lien == "&&" && ok) || (lien == "||" && !ok) {
				var o string
				o, ok = s.tuyau(tuyau, prof)
				s.statut = 0
				if !ok {
					s.statut = 1
				}
				if out.Len()+len(o) > MaxSortie {
					o = o[:max(0, MaxSortie-out.Len())]
				}
				out.WriteString(o)
			}
		}
		tuyau = nil
		lien = suivant
	}
	for i := 0; i < len(jetons) && !s.fermer; i++ {
		j := jetons[i]
		switch j.op {
		case "":
			if s.etapes > MaxEtapes {
				return out.String()
			}
			cur.args = append(cur.args, s.expanser(j.mot, j.cite))
		case ">", ">>":
			if i+1 < len(jetons) && jetons[i+1].op == "" {
				cur.sortieVers, cur.ajout = s.expanser(jetons[i+1].mot, jetons[i+1].cite), j.op == ">>"
				i++
			}
		case "<":
			if i+1 < len(jetons) && jetons[i+1].op == "" {
				cur.entree = jetons[i+1].mot
				i++
			}
		case "2>":
			if i+1 < len(jetons) && jetons[i+1].op == "" {
				i++
			}
		case "2>&1":
		default:
			lancer(j.op)
		}
	}
	if !s.fermer {
		lancer(";")
	}
	return out.String()
}

// expanser : seules $VAR et ${VAR} des variables du shell simulé.
func (s *Shell) expanser(m string, cite bool) string {
	if cite || !strings.ContainsAny(m, "$`") {
		return m
	}
	var b strings.Builder
	for i := 0; i < len(m) && b.Len() <= MaxValeur; i++ {
		if m[i] == '`' {
			k := strings.IndexByte(m[i+1:], '`')
			if k < 0 {
				k = len(m) - i - 1
			}
			b.WriteString(s.substitution(m[i+1 : i+1+k]))
			i += k + 1
			continue
		}
		if m[i] != '$' || i+1 >= len(m) {
			b.WriteByte(m[i])
			continue
		}
		j := i + 1
		switch {
		case strings.HasPrefix(m[j:], "(("):
			k := fermeture(m, j)
			if k-j >= 4 && m[k-2] == ')' {
				if v, ok := s.arith(m[j+2 : k-2]); ok {
					b.WriteString(strconv.FormatInt(v, 10))
				}
			}
			i = k - 1
			continue
		case m[j] == '(':
			k := fermeture(m, j)
			b.WriteString(s.substitution(m[j+1 : max(j+1, k-1)]))
			i = k - 1
			continue
		case m[j] == '?':
			b.WriteString(strconv.Itoa(s.statut))
			i = j
			continue
		case m[j] == '$':
			b.WriteString("1337")
			i = j
			continue
		}
		accol := m[j] == '{'
		if accol {
			j++
		}
		k := j
		for k < len(m) && (m[k] == '_' || m[k] >= 'A' && m[k] <= 'Z' || m[k] >= 'a' && m[k] <= 'z' || m[k] >= '0' && m[k] <= '9') {
			k++
		}
		if k == j {
			b.WriteByte('$')
			continue
		}
		b.WriteString(s.env[m[j:k]])
		if b.Len() > MaxValeur {
			break
		}
		if accol && k < len(m) && m[k] == '}' {
			k++
		}
		i = k - 1
	}
	return b.String()
}

func (s *Shell) tuyau(cmds []simple, prof int) (string, bool) {
	entree := ""
	ok := true
	for _, c := range cmds {
		if s.etapes++; s.etapes > MaxEtapes {
			return "", false
		}
		if c.entree != "" {
			if f := s.fs[s.abs(c.entree)]; f != nil && !f.dossier {
				entree = string(f.contenu)
			}
		}
		var o string
		o, ok = s.commande(c.args, entree, prof)
		if len(o) > MaxSortie {
			o = o[:MaxSortie]
		}
		if c.sortieVers != "" {
			s.ecrire(c.sortieVers, []byte(o), c.ajout)
			o = ""
		}
		entree = o
	}
	return entree, ok
}

// ── système de fichiers simulé ──────────────────────────────────────────────────

func (s *Shell) abs(p string) string {
	if p == "" {
		return s.cwd
	}
	if p == "~" || strings.HasPrefix(p, "~/") {
		p = "/root" + p[1:]
	}
	if !strings.HasPrefix(p, "/") {
		p = path.Join(s.cwd, p)
	}
	return path.Clean(p)
}

func (s *Shell) ecrire(p string, b []byte, ajout bool) bool {
	a := s.abs(p)
	if a == "/dev/null" {
		return true
	}
	parent := s.fs[path.Dir(a)]
	if parent == nil || !parent.dossier || strings.HasPrefix(a, "/proc/") {
		return false
	}
	f := s.fs[a]
	if f != nil && f.dossier {
		return false
	}
	if f == nil {
		if len(s.fs) >= MaxFichiers {
			return false
		}
		f = &fichier{mode: "-rw-r--r--"}
		s.fs[a] = f
	}
	if !ajout {
		s.octets -= len(f.contenu)
		f.contenu = nil
		f.fictif = false
		f.taille = 0
	}
	s.etapes += len(b) / 65536
	if s.octets+len(b) > MaxFS {
		b = b[:max(0, MaxFS-s.octets)]
	}
	f.contenu = append(f.contenu, b...)
	f.taille += len(b)
	s.octets += len(b)
	if len(f.contenu) >= 4 && string(f.contenu[:4]) == "\x7fELF" && (!ajout || len(f.contenu)-len(b) < 4) {
		s.relever("binaire", "", 0, a)
	}
	return true
}

func (s *Shell) creerFictif(p string, taille int) {
	a := s.abs(p)
	if parent := s.fs[path.Dir(a)]; parent == nil || !parent.dossier || len(s.fs) >= MaxFichiers {
		return
	}
	if f := s.fs[a]; f != nil {
		s.octets -= len(f.contenu)
	}
	s.fs[a] = &fichier{fictif: true, taille: taille, mode: "-rw-r--r--"}
}

// relever enregistre un indicateur ; pour un binaire déposé, seule son empreinte (jamais le contenu brut, M3).
func (s *Shell) relever(genre, outil string, port int, valeur string) {
	if genre == "binaire" {
		f := s.fs[valeur]
		h := sha256.Sum256(f.contenu)
		valeur = valeur + " sha256:" + hex.EncodeToString(h[:]) + " octets:" + strconv.Itoa(len(f.contenu))
	}
	if len(s.ioc) < 64 {
		s.ioc = append(s.ioc, journal.IoC{Genre: genre, Valeur: journal.Assainir(valeur, 512), Outil: outil, Port: port})
	}
}

// ── commandes ───────────────────────────────────────────────────────────────────

var appletsConnus = map[string]bool{"echo": true, "printf": true, "cat": true, "cd": true, "ls": true, "pwd": true,
	"uname": true, "chmod": true, "rm": true, "mkdir": true, "cp": true, "mv": true, "ps": true, "sh": true, "ash": true,
	"wget": true, "tftp": true, "ftpget": true, "nc": true, "touch": true, "kill": true, "killall": true, "id": true,
	"whoami": true, "grep": true, "head": true, "tail": true, "wc": true, "free": true, "df": true, "dd": true,
	"sleep": true, "true": true, "false": true, "ln": true, "mount": true, "hostname": true, "busybox": true,
	"export": true, "ulimit": true, "nproc": true, "which": true, "test": true}

func taillePlausible(nom string) int {
	h := sha256.Sum256([]byte(nom))
	return 30000 + int(h[0])<<8 + int(h[1])
}

func (s *Shell) commande(args []string, entree string, prof int) (string, bool) {
	if len(args) == 0 {
		return "", true
	}
	if s.etapes++; s.etapes > MaxEtapes {
		return "", false
	}
	nom := args[0]
	if i := strings.IndexByte(nom, '='); i > 0 && len(args) == 1 {
		s.poserVariable(nom[:i], nom[i+1:])
		return "", true
	}
	base := path.Base(nom)
	if base == "busybox" {
		if len(args) == 1 {
			return "BusyBox v1.24.1 (2019-07-08 10:21:43 CST) multi-call binary.\nUsage: busybox [function [arguments]...]\n", true
		}
		if !appletsConnus[args[1]] {
			return args[1] + ": applet not found\n", false
		}
		return s.commande(args[1:], entree, prof)
	}
	switch base {
	case "enable", "system", "shell", "linuxshell", "true", ":", "export", "ulimit", "sleep", "kill", "killall", "pkill",
		"cd..", "iptables", "sync", "mount", "ln", "history", "unset", "trap":
		if base == "export" {
			for _, a := range args[1:] {
				if k, v, ok := strings.Cut(a, "="); ok {
					s.poserVariable(k, v)
				}
			}
		}
		return "", true
	case "false":
		return "", false
	case "exit", "logout", "quit":
		s.fermer = true
		return "", true
	case "sh", "ash", "bash":
		if len(args) >= 3 && args[1] == "-c" {
			return s.recursif(strings.Join(args[2:], " "), prof)
		}
		if len(args) >= 2 {
			return s.lancerFichier(args[1], prof)
		}
		return "", true
	case "echo":
		return echo(args[1:]), true
	case "printf":
		return printf(args[1:]), true
	case "pwd":
		return s.cwd + "\n", true
	case "cd":
		cible := "/root"
		if len(args) > 1 {
			cible = args[1]
		}
		if f := s.fs[s.abs(cible)]; f != nil && f.dossier {
			s.cwd = s.abs(cible)
			return "", true
		}
		return "-sh: cd: can't cd to " + cible + ": No such file or directory\n", false
	case "cat":
		if len(args) == 1 {
			return entree, true
		}
		var b strings.Builder
		ok := true
		for _, a := range args[1:] {
			if b.Len() >= MaxSortie {
				break
			}
			f := s.fs[s.abs(a)]
			if f != nil {
				s.etapes += len(f.contenu) / 65536
			}
			switch {
			case f == nil:
				b.WriteString("cat: can't open '" + a + "': No such file or directory\n")
				ok = false
			case f.dossier:
				b.WriteString("cat: read error: Is a directory\n")
				ok = false
			case f.fictif:
				b.WriteString("\x7fELF\x01\x01\x01")
			default:
				b.Write(f.contenu)
			}
		}
		return b.String(), ok
	case "ls":
		return s.ls(args[1:]), true
	case "mkdir":
		for _, a := range args[1:] {
			if !strings.HasPrefix(a, "-") && len(s.fs) < MaxFichiers {
				if p := s.fs[path.Dir(s.abs(a))]; p != nil && p.dossier && s.fs[s.abs(a)] == nil {
					s.fs[s.abs(a)] = &fichier{dossier: true, mode: "drwxr-xr-x"}
				}
			}
		}
		return "", true
	case "rm":
		for _, a := range args[1:] {
			if strings.HasPrefix(a, "-") {
				continue
			}
			x := s.abs(a)
			for k, f := range s.fs {
				if k == x || strings.HasPrefix(k, x+"/") {
					if !strings.HasPrefix(k, "/proc") && k != "/" {
						s.octets -= len(f.contenu)
						delete(s.fs, k)
					}
				}
			}
		}
		return "", true
	case "touch":
		for _, a := range args[1:] {
			if s.fs[s.abs(a)] == nil {
				s.ecrire(a, nil, false)
			}
		}
		return "", true
	case "cp", "mv":
		var p []string
		for _, a := range args[1:] {
			if !strings.HasPrefix(a, "-") {
				p = append(p, a)
			}
		}
		if len(p) != 2 {
			return base + ": missing operand\n", false
		}
		src := s.fs[s.abs(p[0])]
		if src == nil || src.dossier {
			return base + ": can't stat '" + p[0] + "': No such file or directory\n", false
		}
		dst := s.abs(p[1])
		if d := s.fs[dst]; d != nil && d.dossier {
			dst = path.Join(dst, path.Base(p[0]))
		}
		if src.fictif {
			s.creerFictif(dst, src.taille)
		} else {
			s.ecrire(dst, append([]byte(nil), src.contenu...), false)
			if f := s.fs[dst]; f != nil {
				f.mode = src.mode
			}
		}
		if base == "mv" {
			s.octets -= len(src.contenu)
			delete(s.fs, s.abs(p[0]))
		}
		return "", true
	case "chmod":
		for _, a := range args[2:] {
			if f := s.fs[s.abs(a)]; f != nil && !f.dossier && strings.ContainsAny(args[1], "7x5+") {
				f.mode = "-rwxrwxrwx"
			}
		}
		return "", true
	case "uname":
		arch := decor.Lire(s.Decor).Uname
		if len(args) > 1 && args[1] == "-m" {
			return arch + "\n", true
		}
		if len(args) > 1 && strings.Contains(args[1], "a") {
			return "Linux localhost 3.10.14 #1 SMP PREEMPT Mon Jul 8 10:21:43 CST 2019 " + arch + " GNU/Linux\n", true
		}
		return "Linux\n", true
	case "id":
		return "uid=0(root) gid=0(root) groups=0(root)\n", true
	case "whoami":
		return "root\n", true
	case "hostname":
		return "localhost\n", true
	case "nproc":
		return "1\n", true
	case "ps":
		return "  PID USER       VSZ STAT COMMAND\n    1 root      1528 S    init\n  412 root      1524 S    /usr/sbin/telnetd -l /bin/login\n  733 root      9216 S    /usr/bin/dvr_main\n  901 root      1532 S    -sh\n", true
	case "free":
		return "             total       used       free     shared    buffers\nMem:         61236      48396      12840          0       2104\n", true
	case "df":
		return "Filesystem           1K-blocks      Used Available Use% Mounted on\n/dev/root                 6528      6528         0 100% /\ntmpfs                    30616        24     30592   0% /tmp\n", true
	case "which":
		if len(args) > 1 && appletsConnus[path.Base(args[1])] {
			return "/bin/" + path.Base(args[1]) + "\n", true
		}
		return "", false
	case "grep":
		if len(args) < 2 {
			return "", false
		}
		texte := entree
		if len(args) > 2 {
			if f := s.fs[s.abs(args[2])]; f != nil {
				texte = string(f.contenu)
			}
		}
		var b strings.Builder
		for _, l := range strings.Split(texte, "\n") {
			if strings.Contains(l, args[1]) {
				b.WriteString(l + "\n")
			}
		}
		return b.String(), b.Len() > 0
	case "head", "tail":
		lignes := strings.SplitAfter(entree, "\n")
		if len(lignes) > 10 {
			if base == "head" {
				lignes = lignes[:10]
			} else {
				lignes = lignes[len(lignes)-10:]
			}
		}
		return strings.Join(lignes, ""), true
	case "wc":
		return fmt.Sprintf("%7d\n", strings.Count(entree, "\n")), true
	case "dd":
		return s.dd(args[1:]), true
	case "test", "[":
		return "", len(args) > 2 && args[1] == "-e" && s.fs[s.abs(args[2])] != nil || len(args) > 2 && args[1] == "-d" && s.fs[s.abs(args[2])] != nil && s.fs[s.abs(args[2])].dossier
	case "wget", "curl", "tftp", "ftpget", "ftpput", "nc", "netcat", "telnet":
		return s.sortie(base, args[1:]), true
	}
	// Fichier du système de fichiers simulé : ./x, /tmp/x
	if strings.Contains(nom, "/") {
		return s.lancerFichier(nom, prof)
	}
	return "-sh: " + nom + ": not found\n", false
}

// substitution : $(cmd) ou `cmd`, joués par le seul interpréteur simulé, récursion bornée, sans saut de ligne final.
func (s *Shell) substitution(l string) string {
	o, _ := s.recursif(l, s.prof)
	if len(o) > MaxValeur {
		o = o[:MaxValeur]
	}
	return strings.TrimRight(o, "\n")
}

// arith : $((…)) en entiers 64 bits, + - * / % et parenthèses ; taille et profondeur bornées.
func (s *Shell) arith(e string) (int64, bool) {
	if len(e) > 256 {
		return 0, false
	}
	a := &arith{t: e, env: s.env}
	v := a.somme(0)
	a.blancs()
	return v, a.ok && a.i == len(a.t)
}

type arith struct {
	t   string
	i   int
	env map[string]string
	ok  bool
}

func (a *arith) blancs() {
	for a.i < len(a.t) && (a.t[a.i] == ' ' || a.t[a.i] == '\t') {
		a.i++
	}
}

func (a *arith) somme(p int) int64 {
	if p == 0 {
		a.ok = true
	}
	v := a.produit(p)
	for a.ok {
		a.blancs()
		if a.i >= len(a.t) || (a.t[a.i] != '+' && a.t[a.i] != '-') {
			return v
		}
		op := a.t[a.i]
		a.i++
		w := a.produit(p)
		if op == '+' {
			v += w
		} else {
			v -= w
		}
	}
	return v
}

func (a *arith) produit(p int) int64 {
	v := a.unaire(p)
	for a.ok {
		a.blancs()
		if a.i >= len(a.t) || strings.IndexByte("*/%", a.t[a.i]) < 0 {
			return v
		}
		op := a.t[a.i]
		a.i++
		w := a.unaire(p)
		switch {
		case op == '*':
			v *= w
		case w == 0:
			a.ok = false
		case op == '/':
			v /= w
		default:
			v %= w
		}
	}
	return v
}

func (a *arith) unaire(p int) int64 {
	if p > 16 {
		a.ok = false
		return 0
	}
	a.blancs()
	if a.i >= len(a.t) {
		a.ok = false
		return 0
	}
	switch c := a.t[a.i]; {
	case c == '-' || c == '+':
		a.i++
		v := a.unaire(p + 1)
		if c == '-' {
			return -v
		}
		return v
	case c == '(':
		a.i++
		v := a.somme(p + 1)
		a.blancs()
		if a.i >= len(a.t) || a.t[a.i] != ')' {
			a.ok = false
			return 0
		}
		a.i++
		return v
	}
	j := a.i
	for j < len(a.t) && (a.t[j] == '_' || a.t[j] == '$' || a.t[j] >= '0' && a.t[j] <= '9' || a.t[j] >= 'a' && a.t[j] <= 'z' || a.t[j] >= 'A' && a.t[j] <= 'Z') {
		j++
	}
	mot := strings.TrimPrefix(a.t[a.i:j], "$")
	a.i = j
	if mot == "" {
		a.ok = false
		return 0
	}
	if mot[0] >= '0' && mot[0] <= '9' {
		v, err := strconv.ParseInt(mot, 0, 64)
		if err != nil {
			a.ok = false
		}
		return v
	}
	v, _ := strconv.ParseInt(strings.TrimSpace(a.env[mot]), 0, 64)
	return v
}

func (s *Shell) recursif(l string, prof int) (string, bool) {
	if prof >= MaxRecursion {
		return "", true
	}
	return s.ligne(l, prof+1), true
}

// lancerFichier : un script texte déposé par le robot est interprété EN SIMULATION ; un binaire ne l'est JAMAIS
// (réponse plausible : rien, comme un démon qui part en tâche de fond).
func (s *Shell) lancerFichier(nom string, prof int) (string, bool) {
	f := s.fs[s.abs(nom)]
	if f == nil {
		return "-sh: " + nom + ": not found\n", false
	}
	if f.dossier {
		return "-sh: " + nom + ": Permission denied\n", false
	}
	if f.fictif || len(f.contenu) >= 4 && string(f.contenu[:4]) == "\x7fELF" {
		s.relever("execution", "", 0, s.abs(nom))
		return "", true
	}
	if prof >= MaxRecursion {
		return "", true
	}
	s.relever("script", "", 0, s.abs(nom))
	var b strings.Builder
	for _, l := range strings.Split(string(f.contenu), "\n") {
		if s.fermer || s.etapes > MaxEtapes {
			break
		}
		if b.Len() < MaxSortie {
			b.WriteString(s.ligne(l, prof+1))
		} else {
			s.ligne(l, prof+1)
		}
	}
	return b.String(), true
}

func (s *Shell) ls(args []string) string {
	long := false
	cible := s.cwd
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			long = long || strings.Contains(a, "l")
		} else {
			cible = s.abs(a)
		}
	}
	f := s.fs[cible]
	if f == nil {
		return "ls: " + cible + ": No such file or directory\n"
	}
	noms := []string{}
	if !f.dossier {
		noms = append(noms, cible)
	} else {
		for k := range s.fs {
			if k != cible && path.Dir(k) == cible {
				noms = append(noms, k)
			}
		}
	}
	sort.Strings(noms)
	var b strings.Builder
	for _, k := range noms {
		x := s.fs[k]
		if long {
			fmt.Fprintf(&b, "%s    1 root     root     %8d Jan  1 00:00 %s\n", x.mode, x.taille, path.Base(k))
		} else {
			b.WriteString(path.Base(k) + "\n")
		}
	}
	return b.String()
}

func (s *Shell) dd(args []string) string {
	var src string
	compte := -1
	bs := 512
	for _, a := range args {
		k, v, _ := strings.Cut(a, "=")
		switch k {
		case "if":
			src = v
		case "count":
			compte, _ = strconv.Atoi(v)
		case "bs":
			bs, _ = strconv.Atoi(v)
		}
	}
	f := s.fs[s.abs(src)]
	if f == nil || f.dossier {
		return "dd: can't open '" + src + "': No such file or directory\n"
	}
	b := f.contenu
	if compte >= 0 && bs > 0 && compte <= len(b)/bs {
		b = b[:compte*bs]
	}
	return string(b)
}

// ── commandes de sortie : relevées, JAMAIS exécutées ───────────────────────────

func (s *Shell) sortie(outil string, args []string) string {
	var cible, local, hote string
	port := 0
	pos := []string{}
	for i := 0; i < len(args); i++ {
		a := args[i]
		suivant := func() string {
			if i+1 < len(args) {
				i++
				return args[i]
			}
			return ""
		}
		switch {
		case outil == "tftp" && (a == "-r"):
			cible = suivant()
		case outil == "tftp" && (a == "-l"):
			local = suivant()
		case outil == "tftp" && a == "-c":
			if suivant() == "get" {
				cible = suivant()
			}
		case (outil == "wget" || outil == "curl") && (a == "-O" || a == "-o" || a == "--output"):
			local = suivant()
		case strings.HasPrefix(a, "-"):
		default:
			pos = append(pos, a)
		}
	}
	switch outil {
	case "wget", "curl":
		for _, p := range pos {
			if strings.Contains(p, "://") || strings.Contains(p, ".") {
				u := p
				if !strings.Contains(u, "://") {
					u = "http://" + u
				}
				s.relever("url", outil, 0, u)
				if pu, err := url.Parse(u); err == nil {
					hote = pu.Hostname()
					if pp, err := strconv.Atoi(pu.Port()); err == nil {
						port = pp
					}
				}
				if local == "" {
					if pu, err := url.Parse(u); err == nil {
						local = path.Base(pu.Path)
					}
				}
				break
			}
		}
	case "tftp":
		if len(pos) > 0 {
			hote = pos[0]
		}
		if len(pos) > 1 {
			port, _ = strconv.Atoi(pos[1])
		}
		if local == "" {
			local = path.Base(cible)
		}
		if cible != "" {
			s.relever("url", "tftp", port, "tftp://"+hote+"/"+cible)
		}
	case "ftpget":
		if len(pos) >= 3 {
			hote, local = pos[0], pos[1]
			s.relever("url", "ftpget", 0, "ftp://"+hote+"/"+pos[2])
		}
	default: // nc, telnet, ftpput
		if len(pos) > 0 {
			hote = pos[0]
		}
		if len(pos) > 1 {
			port, _ = strconv.Atoi(pos[1])
		}
	}
	if hote != "" {
		genre := "hote"
		if a, err := netip.ParseAddr(hote); err == nil && a.IsValid() {
			genre = "ip"
		}
		s.relever(genre, outil, port, hote)
	}
	if local != "" && local != "." && local != "/" && local != "-" {
		s.creerFictif(local, taillePlausible(local))
		s.relever("fichier", outil, 0, s.abs(local))
	}
	if len(pos) == 0 && cible == "" && (outil == "wget" || outil == "tftp" || outil == "curl") {
		return "BusyBox v1.24.1 (2019-07-08 10:21:43 CST) multi-call binary.\n\nUsage: " + outil + " [OPTIONS] URL\n"
	}
	switch outil {
	case "wget":
		if local == "-" {
			return ""
		}
		return fmt.Sprintf("Connecting to %s (%s:80)\n%-20s 100%% |*******************************| %d  0:00:00 ETA\n", hote, hote, path.Base(local), taillePlausible(local)/1024)
	case "tftp", "ftpget", "curl":
		return ""
	}
	return ""
}

// echo et printf de BusyBox (séquences \xNN, \NNN, \n, \t…).
func echo(args []string) string {
	e, n := false, false
	for len(args) > 0 && strings.HasPrefix(args[0], "-") && strings.Trim(args[0], "-neE") == "" && len(args[0]) > 1 {
		e = e || strings.Contains(args[0], "e")
		n = n || strings.Contains(args[0], "n")
		args = args[1:]
	}
	t := strings.Join(args, " ")
	if e {
		t = echappements(t)
	}
	if !n {
		t += "\n"
	}
	return t
}

func printf(args []string) string {
	if len(args) == 0 {
		return ""
	}
	f := echappements(args[0])
	rest := args[1:]
	var b strings.Builder
	for i := 0; i < len(f); i++ {
		if f[i] == '%' && i+1 < len(f) {
			i++
			switch f[i] {
			case 'd':
				if len(rest) > 0 {
					v, _ := strconv.ParseInt(rest[0], 0, 64)
					b.WriteString(strconv.FormatInt(v, 10))
					rest = rest[1:]
				}
			case 's', 'b':
				if len(rest) > 0 {
					v := rest[0]
					if f[i] == 'b' {
						v = echappements(v)
					}
					b.WriteString(v)
					rest = rest[1:]
				}
			case 'x', 'X', 'o', 'u', 'i':
				if len(rest) > 0 {
					v, _ := strconv.ParseInt(rest[0], 0, 64)
					base := map[byte]int{'x': 16, 'X': 16, 'o': 8}[f[i]]
					if base == 0 {
						base = 10
					}
					t := strconv.FormatInt(v, base)
					if f[i] == 'X' {
						t = strings.ToUpper(t)
					}
					b.WriteString(t)
					rest = rest[1:]
				}
			case 'c':
				if len(rest) > 0 && rest[0] != "" {
					b.WriteByte(rest[0][0])
					rest = rest[1:]
				}
			case '%':
				b.WriteByte('%')
			}
			continue
		}
		b.WriteByte(f[i])
	}
	return b.String()
}

func echappements(t string) string {
	var b strings.Builder
	for i := 0; i < len(t); i++ {
		if t[i] != '\\' || i+1 >= len(t) {
			b.WriteByte(t[i])
			continue
		}
		i++
		switch c := t[i]; c {
		case 'n':
			b.WriteByte('\n')
		case 't':
			b.WriteByte('\t')
		case 'r':
			b.WriteByte('\r')
		case '\\':
			b.WriteByte('\\')
		case 'x':
			j := i + 1
			for j < len(t) && j < i+3 && strings.IndexByte("0123456789abcdefABCDEF", t[j]) >= 0 {
				j++
			}
			if v, err := strconv.ParseUint(t[i+1:j], 16, 8); err == nil {
				b.WriteByte(byte(v))
				i = j - 1
			} else {
				b.WriteString("\\x")
			}
		case '0', '1', '2', '3', '4', '5', '6', '7':
			j := i
			for j < len(t) && j < i+4 && t[j] >= '0' && t[j] <= '7' {
				j++
			}
			v, _ := strconv.ParseUint(t[i:j], 8, 16)
			b.WriteByte(byte(v))
			i = j - 1
		default:
			b.WriteByte('\\')
			b.WriteByte(c)
		}
	}
	return b.String()
}
