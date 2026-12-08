// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package collecte

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/textproto"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	TailleMax = 20 << 20
	Delai     = 30 * time.Second
)

var (
	ErrTropGrand = errors.New("taille au-delà de 20 Mo")
	ErrAdresse   = errors.New("adresse résolue refusée")
)

// Resultat : ce que le collecteur a obtenu ; Contenu reste en mémoire et n'est jamais écrit en clair.
type Resultat struct {
	IP      string
	Code    int
	Contenu []byte
}

// controle : vérifie l'adresse RÉELLE au moment du connect (après résolution, à chaque tentative et redirection).
// controleConnexion : garde de chaque connexion ; remplacée seulement par les tests.
var controleConnexion = controle

func controle(_ string, adresse string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(adresse)
	if err != nil || !Permise(ap.Addr()) {
		return ErrAdresse
	}
	p := int(ap.Port())
	if !PortTCPAdmis(p) && p != 69 && p != 21 {
		return ErrAdresse
	}
	return nil
}

// ResolveurLocal : le DNS passe par Unbound de la box (règle « DNS unique vers la box »), jamais en direct.
var ResolveurLocal = "127.0.0.1:53"

var resolveur = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, reseau, _ string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, reseau, ResolveurLocal)
}}

// Resoudre : toutes les adresses doivent être publiques (pas de mélange qu'un rebinding exploiterait) ; rendues
// IPv4 d'abord (gk2 n'a pas de route IPv6 sortante), dans l'ordre du résolveur sinon.
func Resoudre(ctx context.Context, hote string) ([]netip.Addr, error) {
	if a, err := netip.ParseAddr(hote); err == nil {
		if !Permise(a) {
			return nil, ErrAdresse
		}
		return []netip.Addr{a.Unmap()}, nil
	}
	ips, err := resolveur.LookupNetIP(ctx, "ip", hote)
	if err != nil || len(ips) == 0 {
		return nil, fmt.Errorf("résolution : %w", err)
	}
	for _, a := range ips {
		if !Permise(a) {
			return nil, ErrAdresse
		}
	}
	return Ordonner(ips), nil
}

// Ordonner : IPv4 d'abord, puis IPv6, sans doublon.
func Ordonner(ips []netip.Addr) []netip.Addr {
	var v4, v6 []netip.Addr
	vu := map[netip.Addr]bool{}
	for _, a := range ips {
		a = a.Unmap()
		if vu[a] {
			continue
		}
		vu[a] = true
		if a.Is4() {
			v4 = append(v4, a)
		} else {
			v6 = append(v6, a)
		}
	}
	return append(v4, v6...)
}

// Recolter : un GET ou un RRQ, borné à 20 Mo et 30 s ; chaque adresse résolue est essayée tant que la précédente
// échoue à la connexion (route absente, refus) ; une réponse obtenue arrête les essais.
func Recolter(ctx context.Context, c Cible) (Resultat, error) {
	ctx, fin := context.WithTimeout(ctx, Delai)
	defer fin()
	ips, err := Resoudre(ctx, c.Hote)
	if err != nil {
		return Resultat{}, err
	}
	var r Resultat
	for _, ip := range ips {
		switch c.Schema {
		case "tftp":
			r, err = tftp(ctx, ip, c.Chemin)
		case "ftp":
			r, err = ftpRetr(ctx, ip, c.Port, c.Chemin)
		default:
			r, err = httpGet(ctx, ip, c)
		}
		if err == nil || r.Code != 0 || ctx.Err() != nil || errors.Is(err, ErrTropGrand) {
			return r, err
		}
	}
	return r, err
}

func lireBorne(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, TailleMax+1))
	if len(b) > TailleMax {
		return nil, ErrTropGrand
	}
	return b, err
}

func httpGet(ctx context.Context, ip netip.Addr, c Cible) (Resultat, error) {
	dialer := &net.Dialer{Timeout: 10 * time.Second, Control: controleConnexion}
	cible := net.JoinHostPort(ip.String(), strconv.Itoa(c.Port))
	tr := &http.Transport{
		// Épinglé : on se connecte à l'adresse vérifiée, jamais à une nouvelle résolution du nom.
		DialContext:       func(ctx context.Context, n, _ string) (net.Conn, error) { return dialer.DialContext(ctx, "tcp", cible) },
		Proxy:             nil,
		TLSClientConfig:   &tls.Config{ServerName: c.Hote, InsecureSkipVerify: true}, // serveur d'un robot : aucun secret envoyé, le contenu est la preuve
		DisableKeepAlives: true, MaxResponseHeaderBytes: 64 << 10, ResponseHeaderTimeout: 15 * time.Second,
	}
	cl := &http.Client{Transport: tr, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		// Redirection admise seulement vers le même hôte, le même schéma et le même port (la connexion reste épinglée).
		if len(via) >= 3 || req.URL.Hostname() != c.Hote || req.URL.Scheme != c.Schema || portDe(req.URL.Scheme, req.URL.Port()) != c.Port {
			return http.ErrUseLastResponse
		}
		return nil
	}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.Schema+"://"+net.JoinHostPort(c.Hote, strconv.Itoa(c.Port))+c.Chemin, nil)
	if err != nil {
		return Resultat{}, err
	}
	req.Header.Set("User-Agent", AgentPour(c.Agent))
	rep, err := cl.Do(req)
	if err != nil {
		return Resultat{IP: ip.String()}, err
	}
	defer rep.Body.Close()
	r := Resultat{IP: ip.String(), Code: rep.StatusCode}
	if rep.StatusCode != http.StatusOK {
		return r, nil
	}
	r.Contenu, err = lireBorne(rep.Body)
	return r, err
}

// AgentPour : User-Agent du client que le robot a lancé dans la session (#4475). BusyBox wget envoie « Wget »
// tel quel ; curl s'annonce « curl/7.x ». Toute autre valeur retombe sur « Wget » (cas le plus courant des chargeurs).
func AgentPour(outil string) string {
	switch outil {
	case "curl":
		return "curl/7.88.1"
	default:
		return "Wget"
	}
}

func portDe(schema, p string) int {
	if p == "" {
		return map[string]int{"http": 80, "https": 443}[schema]
	}
	n, _ := strconv.Atoi(p)
	return n
}

// portTFTP : 69 ; remplacé seulement par les tests (serveur local sur un port libre).
var portTFTP = 69

// tftp : RRQ en mode octet, réponses acceptées seulement de l'adresse vérifiée ; le port de transfert du serveur est
// fixé par son premier bloc (RFC 1350).
func tftp(ctx context.Context, ip netip.Addr, fichier string) (Resultat, error) {
	reseau := "udp4"
	if ip.Is6() {
		reseau = "udp6"
	}
	pc, err := net.ListenPacket(reseau, ":0")
	if err != nil {
		return Resultat{}, err
	}
	defer pc.Close()
	if dl, ok := ctx.Deadline(); ok {
		pc.SetDeadline(dl)
	}
	serveur := &net.UDPAddr{IP: ip.AsSlice(), Port: portTFTP}
	rrq := append(append(append([]byte{0, 1}, fichier...), 0), "octet\x00"...)
	if _, err := pc.WriteTo(rrq, serveur); err != nil {
		return Resultat{IP: ip.String()}, err
	}
	var out bytes.Buffer
	var tid *net.UDPAddr
	attendu := uint16(1)
	tampon := make([]byte, 4+512)
	for {
		n, de, err := pc.ReadFrom(tampon)
		if err != nil {
			return Resultat{IP: ip.String()}, err
		}
		u, ok := de.(*net.UDPAddr)
		if !ok || !u.IP.Equal(serveur.IP) || n < 4 || (tid != nil && u.Port != tid.Port) {
			continue
		}
		op := binary.BigEndian.Uint16(tampon[:2])
		if op == 5 {
			return Resultat{IP: ip.String(), Code: 500 + int(binary.BigEndian.Uint16(tampon[2:4]))}, nil
		}
		if op != 3 || binary.BigEndian.Uint16(tampon[2:4]) != attendu {
			continue
		}
		tid = u
		out.Write(tampon[4:n])
		if out.Len() > TailleMax {
			return Resultat{IP: ip.String()}, ErrTropGrand
		}
		pc.WriteTo([]byte{0, 4, byte(attendu >> 8), byte(attendu)}, tid)
		if n < 4+512 {
			return Resultat{IP: ip.String(), Code: 200, Contenu: out.Bytes()}, nil
		}
		attendu++
	}
}

// ftpRetr : RETR anonyme en mode binaire et passif (#4574), comme « ftpget -u anonymous -p anonymous ». Le canal de
// données va TOUJOURS à l'adresse vérifiée du canal de contrôle (l'adresse annoncée par PASV est ignorée : pas de
// rebond FXP vers un tiers) et sur un port haut ; les deux connexions passent par la même garde. Aucun identifiant du
// robot n'est rejoué. Réponses de contrôle bornées à 64 Kio, données à 20 Mo, délai du contexte.
func ftpRetr(ctx context.Context, ip netip.Addr, port int, chemin string) (Resultat, error) {
	r := Resultat{IP: ip.String()}
	if strings.ContainsAny(chemin, "\r\n\x00") || chemin == "" {
		return r, errors.New("chemin FTP refusé")
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second, Control: controleConnexion}
	ctrl, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(port)))
	if err != nil {
		return r, err
	}
	defer ctrl.Close()
	if dl, ok := ctx.Deadline(); ok {
		ctrl.SetDeadline(dl)
	}
	tp := textproto.NewReader(bufio.NewReader(io.LimitReader(ctrl, 64<<10)))
	// echange : envoie une commande (vide = lire l'accueil) et rend le code et le message.
	echange := func(cmd string, attendus ...int) (int, string, error) {
		if cmd != "" {
			if _, err := io.WriteString(ctrl, cmd+"\r\n"); err != nil {
				return 0, "", err
			}
		}
		code, msg, err := tp.ReadResponse(0)
		if err != nil && code == 0 {
			return 0, "", err
		}
		for _, a := range attendus {
			if code/100 == a/100 && (a%100 == 0 || code == a) {
				return code, msg, nil
			}
		}
		return code, msg, fmt.Errorf("ftp %q : réponse %d", strings.Fields(cmd + " accueil")[0], code)
	}
	if code, _, err := echange("", 200); err != nil {
		r.Code = code
		return r, err
	}
	code, _, err := echange("USER anonymous", 230, 331)
	if err != nil {
		r.Code = code
		return r, err
	}
	if code == 331 {
		if code, _, err := echange("PASS anonymous@", 200); err != nil {
			r.Code = code
			return r, err
		}
	}
	if code, _, err := echange("TYPE I", 200); err != nil {
		r.Code = code
		return r, err
	}
	pdonnees := 0
	if _, msg, err := echange("EPSV", 229); err == nil {
		pdonnees = portEPSV(msg)
	} else if ip.Is4() {
		if _, msg, err := echange("PASV", 227); err == nil {
			pdonnees = portPASV(msg)
		}
	}
	if pdonnees < 1024 || pdonnees > 65535 {
		return r, errors.New("ftp : port de données refusé")
	}
	donnees, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(pdonnees)))
	if err != nil {
		return r, err
	}
	defer donnees.Close()
	if dl, ok := ctx.Deadline(); ok {
		donnees.SetDeadline(dl)
	}
	if code, _, err := echange("RETR "+chemin, 100); err != nil {
		r.Code = code
		return r, err
	}
	contenu, err := lireBorne(donnees)
	if err != nil {
		return r, err
	}
	donnees.Close()
	if code, _, err := echange("", 200); err != nil {
		r.Code = code
		return r, err
	}
	echange("QUIT", 200)
	r.Code, r.Contenu = 200, contenu
	return r, nil
}

// portEPSV : « 229 Entering Extended Passive Mode (|||port|) ».
func portEPSV(msg string) int {
	i, j := strings.Index(msg, "(|||"), strings.LastIndex(msg, "|)")
	if i < 0 || j <= i+4 {
		return 0
	}
	n, _ := strconv.Atoi(msg[i+4 : j])
	return n
}

// portPASV : « 227 Entering Passive Mode (h1,h2,h3,h4,p1,p2) » ; l'adresse h1-h4 est ignorée.
func portPASV(msg string) int {
	i, j := strings.Index(msg, "("), strings.LastIndex(msg, ")")
	if i < 0 || j <= i {
		return 0
	}
	p := strings.Split(msg[i+1:j], ",")
	if len(p) != 6 {
		return 0
	}
	a, e1 := strconv.Atoi(strings.TrimSpace(p[4]))
	b, e2 := strconv.Atoi(strings.TrimSpace(p[5]))
	if e1 != nil || e2 != nil || a < 0 || a > 255 || b < 0 || b > 255 {
		return 0
	}
	return a<<8 | b
}
