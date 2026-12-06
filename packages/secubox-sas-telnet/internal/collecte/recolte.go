// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package collecte

import (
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
	"strconv"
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
func controle(_ string, adresse string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(adresse)
	if err != nil || !Permise(ap.Addr()) {
		return ErrAdresse
	}
	p := int(ap.Port())
	if !PortsHTTP[p] && p != 69 {
		return ErrAdresse
	}
	return nil
}

// Resoudre : toutes les adresses doivent être publiques (pas de mélange qu'un rebinding exploiterait) ; rend la première.
func Resoudre(ctx context.Context, hote string) (netip.Addr, error) {
	if a, err := netip.ParseAddr(hote); err == nil {
		if !Permise(a) {
			return netip.Addr{}, ErrAdresse
		}
		return a.Unmap(), nil
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", hote)
	if err != nil || len(ips) == 0 {
		return netip.Addr{}, fmt.Errorf("résolution : %w", err)
	}
	for _, a := range ips {
		if !Permise(a) {
			return netip.Addr{}, ErrAdresse
		}
	}
	return Choisir(ips), nil
}

// Choisir : IPv4 d'abord (sur gk2, aucune route IPv6 sortante : « no route to host »), sinon la première.
func Choisir(ips []netip.Addr) netip.Addr {
	for _, a := range ips {
		if a.Unmap().Is4() {
			return a.Unmap()
		}
	}
	return ips[0].Unmap()
}

// Recolter : un GET ou un RRQ, borné à 20 Mo et 30 s.
func Recolter(ctx context.Context, c Cible) (Resultat, error) {
	ctx, fin := context.WithTimeout(ctx, Delai)
	defer fin()
	ip, err := Resoudre(ctx, c.Hote)
	if err != nil {
		return Resultat{}, err
	}
	if c.Schema == "tftp" {
		return tftp(ctx, ip, c.Chemin)
	}
	return httpGet(ctx, ip, c)
}

func lireBorne(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, TailleMax+1))
	if len(b) > TailleMax {
		return nil, ErrTropGrand
	}
	return b, err
}

func httpGet(ctx context.Context, ip netip.Addr, c Cible) (Resultat, error) {
	dialer := &net.Dialer{Timeout: 10 * time.Second, Control: controle}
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
	req.Header.Set("User-Agent", "Wget")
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

func portDe(schema, p string) int {
	if p == "" {
		return map[string]int{"http": 80, "https": 443}[schema]
	}
	n, _ := strconv.Atoi(p)
	return n
}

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
	serveur := &net.UDPAddr{IP: ip.AsSlice(), Port: 69}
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
