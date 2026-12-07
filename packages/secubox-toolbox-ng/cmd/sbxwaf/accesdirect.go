// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

// SecuBox-Deb :: sbxwaf :: journal d'accès des amonts directs (#4529)
//
// Un vhost DMZ (kforum, lgm…) est relayé par sbxwaf DIRECTEMENT vers son amont
// (10.6.2.30:8080) sans traverser nginx : aucun journal d'accès ne le voit, et
// secubox-metrics (vhost_stats.py) l'ignore. Pour chaque requête relayée vers un
// amont qui n'est PAS le nginx local, on écrit une ligne au format exact de
// /var/log/nginx/secubox-hosts.log (« hôte » + combined) :
//
//	hote ip - - [02/Jan/2006:15:04:05 -0700] "GET /x HTTP/1.1" 200 123 "ref" "ua"
//
// Chemin chaud : formatage d'une ligne bornée puis envoi NON BLOQUANT dans un
// canal ; canal plein = ligne abandonnée et comptée. Un seul écrivain de fond
// vide le canal par lots, ouvre le fichier en O_APPEND, écrit, referme (la
// rotation par renommage est donc sans risque). Toute erreur d'écriture est
// comptée et ignorée : le proxy n'attend jamais le disque.
package main

import (
	"bufio"
	"errors"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	accesFile       = 4096        // lignes en attente au plus
	accesLot        = 64 * 1024   // octets écrits par lot au plus avant écriture
	accesPeriode    = time.Second // délai maximal avant écriture d'un lot
	accesMaxHote    = 253         // longueur maximale d'un nom DNS
	accesMaxChemin  = 2048        // chemin + requête
	accesMaxChamp   = 512         // référent, agent
	accesFormatDate = "02/Jan/2006:15:04:05 -0700"
)

// AccesDirect journalise les requêtes relayées vers un amont direct.
type AccesDirect struct {
	chemin    string
	portsNgx  map[int]bool // ports du nginx local (sur une adresse de bouclage)
	lignes    chan []byte
	abandons  atomic.Int64 // file pleine
	echecs    atomic.Int64 // ouverture ou écriture refusée
	fin       chan struct{}
	finUnique sync.Once
	termine   chan struct{}
}

// NewAccesDirect démarre l'écrivain de fond. portsNginx : ports du nginx local
// (« 80,9080 ») ; un amont de bouclage sur l'un d'eux est déjà journalisé par nginx.
func NewAccesDirect(chemin, portsNginx string) *AccesDirect {
	a := &AccesDirect{
		chemin:   chemin,
		portsNgx: map[int]bool{},
		lignes:   make(chan []byte, accesFile),
		fin:      make(chan struct{}),
		termine:  make(chan struct{}),
	}
	for _, p := range strings.Split(portsNginx, ",") {
		if n, err := strconv.Atoi(strings.TrimSpace(p)); err == nil && n > 0 && n < 65536 {
			a.portsNgx[n] = true
		}
	}
	go a.ecrivain()
	return a
}

// Direct dit si l'amont ip:port n'est PAS le nginx local.
func (a *AccesDirect) Direct(ip string, port int) bool {
	if a == nil || ip == "" {
		return false
	}
	h := strings.Trim(ip, "[]")
	if h == "localhost" {
		return !a.portsNgx[port]
	}
	if p := net.ParseIP(h); p != nil && p.IsLoopback() {
		return !a.portsNgx[port]
	}
	return true
}

// Abandons et Echecs : compteurs exposés aux tests et au journal du service.
func (a *AccesDirect) Abandons() int64 { return a.abandons.Load() }
func (a *AccesDirect) Echecs() int64   { return a.echecs.Load() }

// Noter formate la ligne et la confie à l'écrivain sans jamais bloquer.
func (a *AccesDirect) Noter(hote, ip string, r *http.Request, statut int, octets int64, quand time.Time) {
	if a == nil {
		return
	}
	ligne := formaterAcces(hote, ip, r, statut, octets, quand)
	select {
	case a.lignes <- ligne:
	default:
		a.abandons.Add(1)
	}
}

// Fermer vide la file et arrête l'écrivain (tests, arrêt propre).
func (a *AccesDirect) Fermer() {
	if a == nil {
		return
	}
	a.finUnique.Do(func() { close(a.fin) })
	<-a.termine
}

func (a *AccesDirect) ecrivain() {
	defer close(a.termine)
	tic := time.NewTicker(accesPeriode)
	defer tic.Stop()
	var lot []byte
	vider := func() {
		if len(lot) == 0 {
			return
		}
		if err := a.ecrire(lot); err != nil {
			a.echecs.Add(1)
		}
		lot = lot[:0]
	}
	for {
		select {
		case l := <-a.lignes:
			lot = append(lot, l...)
			if len(lot) >= accesLot {
				vider()
			}
		case <-tic.C:
			vider()
		case <-a.fin:
			for {
				select {
				case l := <-a.lignes:
					lot = append(lot, l...)
				default:
					vider()
					return
				}
			}
		}
	}
}

func (a *AccesDirect) ecrire(b []byte) error {
	f, err := os.OpenFile(a.chemin, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o640)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if e := f.Close(); err == nil {
		err = e
	}
	return err
}

// formaterAcces rend une ligne secubox-hosts.log terminée par « \n ». Chaque
// champ est borné et échappé comme nginx (« " », « \ » et octets de contrôle en
// \xHH) : une ligne ne peut ni en forger une autre ni casser le motif de lecture.
func formaterAcces(hote, ip string, r *http.Request, statut int, octets int64, quand time.Time) []byte {
	h := strings.ToLower(strings.TrimSpace(hote))
	if bare, _, err := net.SplitHostPort(h); err == nil {
		h = bare
	}
	h = champHote(h)
	if ip == "" {
		ip = "-"
	}
	ip = champ(ip, 64)
	if strings.ContainsAny(ip, " \"") {
		ip = "-"
	}
	methode := r.Method
	if methode == "" || len(methode) > 16 || strings.ToUpper(methode) != methode || strings.ContainsAny(methode, " \"\\") {
		methode = "OTHER"
	}
	// Chemin + requête seulement, même pour une requête en forme absolue.
	chemin := r.RequestURI
	if r.URL != nil {
		chemin = r.URL.RequestURI()
	}
	chemin = strings.ReplaceAll(champ(chemin, accesMaxChemin), " ", "%20")
	if chemin == "" {
		chemin = "-"
	}
	proto := r.Proto
	if !strings.HasPrefix(proto, "HTTP/") || len(proto) > 10 {
		proto = "HTTP/1.1"
	}
	if statut < 100 || statut > 999 {
		statut = 0
	}
	if octets < 0 {
		octets = 0
	}
	ref := champ(r.Referer(), accesMaxChamp)
	if ref == "" {
		ref = "-"
	}
	ua := champ(r.UserAgent(), accesMaxChamp)
	if ua == "" {
		ua = "-"
	}
	var b strings.Builder
	b.Grow(len(h) + len(ip) + len(chemin) + len(ref) + len(ua) + 96)
	b.WriteString(h)
	b.WriteByte(' ')
	b.WriteString(ip)
	b.WriteString(" - - [")
	b.WriteString(quand.Format(accesFormatDate))
	b.WriteString("] \"")
	b.WriteString(methode)
	b.WriteByte(' ')
	b.WriteString(chemin)
	b.WriteByte(' ')
	b.WriteString(proto)
	b.WriteString("\" ")
	if statut == 0 {
		b.WriteString("000")
	} else {
		b.WriteString(strconv.Itoa(statut))
	}
	b.WriteByte(' ')
	b.WriteString(strconv.FormatInt(octets, 10))
	b.WriteString(" \"")
	b.WriteString(ref)
	b.WriteString("\" \"")
	b.WriteString(ua)
	b.WriteString("\"\n")
	return []byte(b.String())
}

// champHote ne garde que les caractères admis par le lecteur ([A-Za-z0-9._:-]).
func champHote(h string) string {
	if len(h) > accesMaxHote {
		h = h[:accesMaxHote]
	}
	ok := h != ""
	for i := 0; i < len(h) && ok; i++ {
		c := h[i]
		ok = c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == ':' || c == '-'
	}
	if !ok {
		return "-"
	}
	return h
}

// champ tronque à max octets puis échappe à la manière de nginx.
func champ(s string, max int) string {
	if len(s) > max {
		s = s[:max]
	}
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '"' || c == '\\' || c < 0x20 || c >= 0x7f {
			b.WriteString(`\x`)
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&0xf])
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

// accesRecorder retient le statut et le volume du corps rendu au client.
type accesRecorder struct {
	http.ResponseWriter
	statut int
	octets int64
}

func (s *accesRecorder) WriteHeader(code int) {
	if s.statut == 0 {
		s.statut = code
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *accesRecorder) Write(b []byte) (int, error) {
	if s.statut == 0 {
		s.statut = http.StatusOK
	}
	n, err := s.ResponseWriter.Write(b)
	s.octets += int64(n)
	return n, err
}

func (s *accesRecorder) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Hijack : les WebSocket traversent ce enveloppeur comme statusRecorder (#796).
func (s *accesRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if hj, ok := s.ResponseWriter.(http.Hijacker); ok {
		if s.statut == 0 {
			s.statut = http.StatusSwitchingProtocols
		}
		return hj.Hijack()
	}
	return nil, nil, errors.New("accesRecorder: underlying ResponseWriter does not support Hijack")
}

func (s *accesRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }
