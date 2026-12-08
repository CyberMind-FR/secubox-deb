// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package puits

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"time"
)

// interdits : jamais joints par le relais (privé, boucle locale, lien local, multidiffusion, CGNAT, réservés, le banc
// 10.101.0.0/24 compris dans 10/8). Vérifié sur l'adresse RÉSOLUE puis de nouveau au connect.
var interdits = func() []netip.Prefix {
	var p []netip.Prefix
	for _, s := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
		"192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
		"203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
		"::/128", "::1/128", "::ffff:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/23",
		"2001:db8::/32", "2002::/16", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8",
	} {
		p = append(p, netip.MustParsePrefix(s))
	}
	return p
}()

// Permise : vrai seulement pour une adresse IPv4 de monodiffusion publique (le banc ne relaie pas en IPv6 :
// RestrictAddressFamilies=AF_INET AF_UNIX).
func Permise(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || !a.Is4() || !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() ||
		a.IsMulticast() || a.Zone() != "" {
		return false
	}
	for _, p := range interdits {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// PortAmontAdmis : 80, 443, 8080, 21, 69 et ports hauts (chargeurs sur ports hauts) ; jamais courriel ni autres bas.
func PortAmontAdmis(p int) bool {
	return p == 80 || p == 443 || p == 8080 || p == 21 || p == 69 || (p >= 1024 && p <= 65535)
}

// nomValide : nom DNS ou adresse IP littérale, rien d'autre.
func nomValide(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return true
	}
	for _, l := range strings.Split(h, ".") {
		if l == "" || len(l) > 63 {
			return false
		}
		for _, c := range l {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

func resoudreSysteme(ctx context.Context, hote string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", hote)
}

// ResolutionsMax : résolutions DNS réelles par passage, toutes causes (chaque résolution d'un nom choisi par le
// malware atteint le serveur autoritaire de ce nom : canal borné). Au-delà : refus sans résoudre.
const ResolutionsMax = 10

// cible : résout (par le puits) et rend UNE adresse permise. Seules les IPv4 (A) sont retenues ; toutes doivent être
// publiques (un mélange public/privé est le signe d'un rebinding). La connexion se fait ensuite à CETTE adresse.
func (p *Puits) cible(ctx context.Context, e *etatPassage, hote string) (netip.Addr, error) {
	hote = strings.ToLower(strings.TrimSuffix(hote, "."))
	if !nomValide(hote) {
		return netip.Addr{}, ErrNom
	}
	if a, err := netip.ParseAddr(hote); err == nil {
		if !p.Garde(a.Unmap()) {
			return netip.Addr{}, ErrNonPublique
		}
		return a.Unmap(), nil
	}
	p.mu.Lock()
	if e.resolutions >= ResolutionsMax {
		p.mu.Unlock()
		return netip.Addr{}, ErrResolutionsMax
	}
	e.resolutions++
	p.mu.Unlock()
	ips, err := p.Resoudre(ctx, hote)
	if err != nil {
		return netip.Addr{}, ErrResolution
	}
	var choix netip.Addr
	for _, a := range ips {
		a = a.Unmap()
		if !a.Is4() {
			continue // AAAA ignorée : le banc ne relaie qu'en IPv4
		}
		if !p.Garde(a) {
			return netip.Addr{}, ErrNonPublique
		}
		if !choix.IsValid() {
			choix = a
		}
	}
	if !choix.IsValid() {
		return netip.Addr{}, ErrResolution
	}
	return choix, nil
}

// composer : seule sortie TCP ; revérifie adresse et port avant de déléguer à Composer.
func (p *Puits) composer(ctx context.Context, ip netip.Addr, port int) (net.Conn, error) {
	if !p.Garde(ip) || !PortAmontAdmis(port) && port != p.PortsAmont["http"] && port != p.PortsAmont["https"] &&
		port != p.PortsAmont["ftp"] {
		return nil, ErrPortAmont
	}
	return p.Composer(ctx, ip, port)
}

// composerReel : connect avec contrôle noyau de l'adresse effective (défense en profondeur).
func (p *Puits) composerReel(ctx context.Context, ip netip.Addr, port int) (net.Conn, error) {
	d := &net.Dialer{Timeout: 10 * time.Second, Control: func(_, adresse string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(adresse)
		if err != nil || !p.Garde(ap.Addr().Unmap()) {
			return ErrRefuse
		}
		return nil
	}}
	return d.DialContext(ctx, "tcp4", netip.AddrPortFrom(ip, uint16(port)).String())
}

// debit : seau partagé par le passage, sans rafale : N octets lus ne sont rendus qu'après N/taux secondes cumulées.
type debit struct {
	mu   sync.Mutex
	fin  time.Time
	taux int64
}

func (d *debit) attendre(ctx context.Context, n int) error {
	d.mu.Lock()
	now := time.Now()
	if d.fin.Before(now) {
		d.fin = now
	}
	d.fin = d.fin.Add(time.Duration(int64(n) * int64(time.Second) / d.taux))
	f := d.fin
	d.mu.Unlock()
	t := time.NewTimer(time.Until(f))
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

var ErrTropGrand = errors.New("charge au-delà de 20 Mo")

// ecrivainBorne : écrit au débit du passage, au plus TailleMax octets (au-delà : ErrTropGrand, la charge est jetée).
type ecrivainBorne struct {
	ctx context.Context
	w   io.Writer
	d   *debit
	n   int64
}

func (b *ecrivainBorne) Write(x []byte) (int, error) {
	if b.n+int64(len(x)) > TailleMax {
		return 0, ErrTropGrand
	}
	n, err := b.w.Write(x)
	b.n += int64(n)
	if err != nil {
		return n, err
	}
	return n, b.d.attendre(b.ctx, n)
}
