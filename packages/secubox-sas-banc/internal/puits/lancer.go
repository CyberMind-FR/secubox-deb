// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package puits

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// certificatAutosigne : généré au démarrage, jamais écrit sur disque. Le clone n'a pas de racine : il l'accepte ou non.
func certificatAutosigne() (tls.Certificate, error) {
	cle, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	return certificatPour(cle, &cle.PublicKey, x509.KeyUsageDigitalSignature)
}

// certificatAutosigneRSA (#4666) : second certificat, RSA 2048. Les clients TLS anciens des robots (wget/curl de
// busybox, libs embarquées) ne proposent souvent que des suites à échange RSA ou ECDHE-RSA : sans certificat RSA,
// « no cipher suite supported by both client and server » et le téléchargement n'est jamais vu.
func certificatAutosigneRSA() (tls.Certificate, error) {
	cle, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return tls.Certificate{}, err
	}
	return certificatPour(cle, &cle.PublicKey, x509.KeyUsageDigitalSignature|x509.KeyUsageKeyEncipherment)
}

// suitesHeritees (#4666) : puits du banc seulement (aucun secret servi, clone sans racine) — on accepte TOUTES les
// suites que Go sait servir, y compris les héritées (échange RSA, CBC, 3DES), pour voir ce que le robot télécharge.
func suitesHeritees() []uint16 {
	var ids []uint16
	for _, s := range tls.CipherSuites() {
		ids = append(ids, s.ID)
	}
	for _, s := range tls.InsecureCipherSuites() {
		ids = append(ids, s.ID)
	}
	return ids
}

func certificatPour(cle any, pub any, usage x509.KeyUsage) (tls.Certificate, error) {
	sn, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	modele := &x509.Certificate{SerialNumber: sn, Subject: pkix.Name{CommonName: "puits"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(365 * 24 * time.Hour),
		KeyUsage: usage, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, modele, modele, pub, cle)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: cle}, nil
}

// adresseEcoute : refuse l'adresse non spécifiée (0.0.0.0, ::) ou vide : le puits n'écoute QUE sur le banc.
func adresseEcoute(s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(s)
	if err != nil || a.IsUnspecified() || !a.Is4() {
		return netip.Addr{}, ErrAdresseEcoute
	}
	return a, nil
}

// purgerTemporaires : retire les .tmp-clair-* et .tmp-zip-* laissés par un puits tué en plein relais (OOM, SIGKILL) ;
// sans cela une charge resterait EN CLAIR sur l'hôte, hors de son zip (#4574, revue finale). Fichiers réguliers
// seulement (Lstat : un lien est laissé tel quel, jamais suivi), dans passages/<id>/charges/.
func (p *Puits) purgerTemporaires() int {
	n := 0
	if p.Etat == "" {
		return 0
	}
	passages, err := os.ReadDir(filepath.Join(p.Etat, "passages"))
	if err != nil {
		return 0
	}
	for _, e := range passages {
		if !e.IsDir() {
			continue
		}
		d := filepath.Join(p.Etat, "passages", e.Name(), "charges")
		if st, err := os.Lstat(d); err != nil || !st.IsDir() {
			continue
		}
		fichiers, err := os.ReadDir(d)
		if err != nil {
			continue
		}
		for _, f := range fichiers {
			nom := f.Name()
			if !strings.HasPrefix(nom, ".tmp-clair-") && !strings.HasPrefix(nom, ".tmp-zip-") {
				continue
			}
			if f.Type().IsRegular() && os.Remove(filepath.Join(d, nom)) == nil {
				n++
			}
		}
	}
	return n
}

// Lancer : lie les 6 écouteurs (DNS udp+tcp, HTTP, HTTPS, FTP, TFTP, acceptant tcp+udp) sur Adresse SEULEMENT, puis
// pose <Run>/puits-pret. Un seul échec : tout est refermé, rien n'est posé.
func (p *Puits) Lancer() error {
	p.init()
	os.Remove(filepath.Join(p.Run, "puits-pret"))
	p.purgerTemporaires()
	a, err := adresseEcoute(p.Adresse)
	if err != nil {
		return err
	}
	p.adresseDNS = a // avant tout « go » : lu par le DoT intercepté (#4666, dns_dot.go)
	cert, err := certificatAutosigne()
	if err != nil {
		return err
	}
	certRSA, err := certificatAutosigneRSA()
	if err != nil {
		return err
	}
	// #4666 : ECDSA puis RSA (Go choisit selon le ClientHello), toutes suites, TLS 1.0 au moins : puits de banc.
	p.tlsConf = &tls.Config{Certificates: []tls.Certificate{cert, certRSA}, MinVersion: tls.VersionTLS10, //nolint:gosec
		CipherSuites: suitesHeritees()}
	hp := func(port int) string { return net.JoinHostPort(a.String(), strconv.Itoa(port)) }
	tcp := func(nom string, port int) (net.Listener, error) {
		ln, err := net.Listen("tcp4", hp(port))
		if err != nil {
			return nil, err
		}
		p.fermes = append(p.fermes, ln.Close)
		p.Lies[nom] = ln.Addr()
		return ln, nil
	}
	udp := func(nom string, port int) (net.PacketConn, error) {
		pc, err := net.ListenPacket("udp4", hp(port))
		if err != nil {
			return nil, err
		}
		p.fermes = append(p.fermes, pc.Close)
		p.Lies[nom] = pc.LocalAddr()
		return pc, nil
	}
	echec := func(err error) error { p.Fermer(); return err }
	dnsU, err := udp("dns-udp", p.Ports.DNS)
	if err != nil {
		return echec(err)
	}
	dnsT, err := tcp("dns-tcp", p.Ports.DNS)
	if err != nil {
		return echec(err)
	}
	h, err := tcp("http", p.Ports.HTTP)
	if err != nil {
		return echec(err)
	}
	hs, err := tcp("https", p.Ports.HTTPS)
	if err != nil {
		return echec(err)
	}
	f, err := tcp("ftp", p.Ports.FTP)
	if err != nil {
		return echec(err)
	}
	t, err := udp("tftp", p.Ports.TFTP)
	if err != nil {
		return echec(err)
	}
	activerMarque(t)
	autT, err := tcp("autre-tcp", p.Ports.Autre)
	if err != nil {
		return echec(err)
	}
	autU, err := udp("autre-udp", p.Ports.Autre)
	if err != nil {
		return echec(err)
	}
	activerMarque(autU) // #4661 : destination d'origine des datagrammes « autres » (marque nft, comme TFTP)
	activerTproxy(autU) // #4666 Partie B : IP_TRANSPARENT + IP_RECVORIGDSTADDR (TPROXY) pour l'adhésion DHT réelle (V5)
	if p.CanalC2 > 0 {
		cl, err := tcp("canal-c2", p.CanalC2)
		if err != nil {
			return echec(err)
		}
		go p.servirCanalC2(cl)
	}
	sh, shs, shh := p.serveurHTTP("http"), p.serveurHTTP("https"), p.serveurHTTP("http")
	sh.SetKeepAlivesEnabled(false)
	shs.SetKeepAlivesEnabled(false)
	shh.SetKeepAlivesEnabled(false)
	p.httpHaut = nouvelEcouteurInterne(autT.Addr())
	go shh.Serve(p.httpHaut)
	go p.servirDNSUDP(dnsU, a)
	go p.servirDNSTCP(dnsT, a)
	go sh.Serve(borne(h))
	go shs.Serve(tls.NewListener(p.trierTLS(borne(hs)), p.tlsConf)) // #4666 : C2 non TLS sur 443 → corps C2 (transparent)
	go p.accepter(f, p.servirFTP)
	go p.servirTFTP(t)
	go p.servirAutreTCP(autT)
	go p.servirAutreUDP(autU)
	p.fermes = append(p.fermes, sh.Close, shs.Close, shh.Close)
	// Contrat avec secubox-sas-banc@.service (AssertPathExists) : posé SEULEMENT une fois les 6 écouteurs liés.
	if err := os.MkdirAll(p.Run, 0o755); err != nil {
		return echec(err)
	}
	tmp := filepath.Join(p.Run, ".puits-pret.tmp")
	if err := os.WriteFile(tmp, []byte(strconv.Itoa(os.Getpid())+"\n"), 0o644); err != nil {
		return echec(err)
	}
	if err := os.Rename(tmp, filepath.Join(p.Run, "puits-pret")); err != nil {
		return echec(err)
	}
	p.pretPose = true
	return nil
}

// Fermer : retire puits-pret d'abord (plus aucun clone ne démarre), puis ferme les écouteurs.
func (p *Puits) Fermer() {
	os.Remove(filepath.Join(p.Run, "puits-pret"))
	p.pretPose = false
	for _, f := range p.fermes {
		f()
	}
	p.fermes = nil
}

// ecouteurBorne : au plus ConnexionsMax connexions ouvertes ; le surplus est fermé aussitôt (comme accepter).
type ecouteurBorne struct {
	net.Listener
	sem chan struct{}
}

type connBornee struct {
	net.Conn
	une sync.Once
	sem chan struct{}
}

func (c *connBornee) Close() error {
	c.une.Do(func() { <-c.sem })
	return c.Conn.Close()
}

func borne(ln net.Listener) net.Listener { return borneN(ln, ConnexionsMax) }

func borneN(ln net.Listener, n int) net.Listener {
	return &ecouteurBorne{Listener: ln, sem: make(chan struct{}, n)}
}

func (l *ecouteurBorne) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		select {
		case l.sem <- struct{}{}:
			return &connBornee{Conn: c, sem: l.sem}, nil
		default:
			c.Close()
		}
	}
}
