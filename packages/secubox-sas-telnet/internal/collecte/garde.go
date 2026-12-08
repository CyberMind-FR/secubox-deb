// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

// Package collecte : collecteur des charges des robots, HORS du sas (#4428). Il ne fait qu'UNE chose : rejouer un GET
// HTTP(S), un RRQ TFTP ou un RETR FTP anonyme (#4574) vers une URL notée en session ou lue dans un script collecté
// (collecte par rebond, profondeur 1), vers une adresse publique, et ranger le résultat chiffré.
// Rien n'est jamais exécuté ; le brut ne touche jamais le disque.
package collecte

import (
	"errors"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// interdits : plages jamais jointes, vérifiées sur l'adresse RÉSOLUE (et de nouveau au connect, par le dialer).
var interdits = func() []netip.Prefix {
	var p []netip.Prefix
	for _, s := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
		"192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
		"203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
		"::/128", "::1/128", "200::/7", "::ffff:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/23", "2001:db8::/32",
		"2002::/16", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8",
	} {
		p = append(p, netip.MustParsePrefix(s))
	}
	return p
}()

// Permise : vrai seulement pour une adresse de monodiffusion publique.
func Permise(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.Zone() != "" {
		return false
	}
	for _, p := range interdits {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// Cible : URL admise, décomposée.
type Cible struct {
	URL    string
	Schema string // http, https, tftp, ftp (anonyme, #4574)
	Hote   string
	Port   int
	Chemin string
	Agent  string // User-Agent du client vu en session (#4475) ; vide = « Wget »
}

var (
	ErrSchema = errors.New("schéma refusé")
	ErrPort   = errors.New("port refusé")
	ErrHote   = errors.New("hôte refusé")
)

// PortsHTTP : ports bas admis pour HTTP(S) ; TFTP : 69 seulement ; FTP : 21 ou un port haut (#4574).
var PortsHTTP = map[int]bool{80: true, 443: true, 8080: true}

// PortTCPAdmis : 80, 443, 8080 et tout port haut 1024-65535 (les chargeurs Mirai écoutent sur des ports hauts,
// décision du 06/12, #4455). Les autres ports bas, courriel (25, 465, 587) compris, restent refusés.
func PortTCPAdmis(p int) bool {
	return PortsHTTP[p] || (p >= 1024 && p <= 65535)
}

// Analyser : URL notée en session → cible admise, ou erreur. Aucune résolution ici.
func Analyser(brut string) (Cible, error) {
	if len(brut) > 512 {
		return Cible{}, ErrSchema
	}
	u, err := url.Parse(brut)
	if err != nil || u.User != nil || u.Host == "" {
		return Cible{}, ErrSchema
	}
	c := Cible{URL: brut, Schema: strings.ToLower(u.Scheme), Hote: strings.ToLower(u.Hostname()), Chemin: u.EscapedPath()}
	if u.RawQuery != "" {
		c.Chemin += "?" + u.RawQuery
	}
	defaut := map[string]int{"http": 80, "https": 443, "tftp": 69, "ftp": 21}[c.Schema]
	if defaut == 0 {
		return Cible{}, ErrSchema
	}
	c.Port = defaut
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil {
			return Cible{}, ErrPort
		}
		c.Port = n
	}
	switch {
	case c.Schema == "tftp" && c.Port != 69, c.Schema == "ftp" && c.Port != 21 && !PortTCPAdmis(c.Port),
		c.Schema != "tftp" && c.Schema != "ftp" && !PortTCPAdmis(c.Port):
		return Cible{}, ErrPort
	}
	if c.Hote == "" || len(c.Hote) > 253 || strings.ContainsAny(c.Hote, " %/\\@") {
		return Cible{}, ErrHote
	}
	if a, err := netip.ParseAddr(c.Hote); err == nil && !Permise(a) {
		return Cible{}, ErrHote
	}
	if c.Schema == "tftp" || c.Schema == "ftp" {
		// Chemin relatif tel que le client du robot l'envoie ; jamais de fin de ligne (injection de commande FTP).
		c.Chemin = strings.TrimPrefix(u.Path, "/")
		if c.Chemin == "" || len(c.Chemin) > 255 || strings.ContainsAny(c.Chemin, "\r\n\x00") {
			return Cible{}, ErrSchema
		}
	}
	return c, nil
}
