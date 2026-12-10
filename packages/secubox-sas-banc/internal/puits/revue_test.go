// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package puits

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Correctifs de la relecture (C1, I1-I4, mineurs). Aucun accès Internet : faux serveurs en boucle locale.

func TestQuotaAvantResolution(t *testing.T) {
	b := nouveauBanc(t, "p-c1")
	var appels atomic.Int64
	b.p.Resoudre = func(context.Context, string) ([]netip.Addr, error) {
		appels.Add(1)
		return nil, errors.New("NXDOMAIN")
	}
	for i := 0; i < 20; i++ {
		if _, _, err := b.get(t, "http", fmt.Sprintf("d%02d.attaquant.test", i), "/x"); err == nil {
			t.Fatal("réponse remise")
		}
	}
	if appels.Load() > 5 {
		t.Fatalf("%d résolutions pour 5 places", appels.Load())
	}
	if e := b.p.etat("p-c1"); e.charges != ChargesMax {
		t.Fatalf("%d places prises", e.charges)
	}
	if l := lignes(t, b.p, "p-c1"); len(l) != 20 || compter(l, "refuse") != 20 {
		t.Fatalf("journal : %+v", l)
	}
	// Plafond de résolutions par passage, toutes causes.
	e := &etatPassage{}
	appels.Store(0)
	for i := 0; i < 20; i++ {
		b.p.cible(context.Background(), e, "n"+strconv.Itoa(i)+".test")
	}
	if appels.Load() != ResolutionsMax || ResolutionsMax != 10 {
		t.Fatalf("%d résolutions (plafond %d)", appels.Load(), ResolutionsMax)
	}
	if b.sorties.Load() != 0 {
		t.Fatal("sortie")
	}
}

func TestResolutionMixteV4V6(t *testing.T) {
	b := nouveauBanc(t, "p-i1")
	b.p.Garde = boucleLocaleAdmise
	srv := serveurCharges(t)
	b.amont(srv, "http")
	b.dns["double.test"] = []netip.Addr{netip.MustParseAddr("2606:4700::1111"), netip.MustParseAddr("127.0.0.1")}
	b.dns["v6seul.test"] = []netip.Addr{netip.MustParseAddr("2606:4700::1111")}
	r, c, err := b.get(t, "http", "double.test", "/a")
	if err != nil || r.StatusCode != 200 || string(c) != "charge /a" {
		t.Fatalf("double pile refusée : %v %q", err, c)
	}
	if _, _, err := b.get(t, "http", "v6seul.test", "/a"); err == nil {
		t.Fatal("IPv6 seule relayée")
	}
	// Une IPv4 retenue non publique fait toujours refuser.
	if _, err := b.p.cible(context.Background(), &etatPassage{}, "melange.test"); err == nil {
		t.Fatal("nom inconnu accepté")
	}
	b.dns["melange.test"] = []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("2606:4700::1"), netip.MustParseAddr("192.168.1.2")}
	if _, err := b.p.cible(context.Background(), &etatPassage{}, "melange.test"); err == nil {
		t.Fatal("IPv4 privée acceptée")
	}
}

func TestSortieNormalisee(t *testing.T) {
	b := nouveauBanc(t, "p-i2")
	b.p.Garde = boucleLocaleAdmise
	var vu http.Header
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		vu = r.Header.Clone()
		mu.Unlock()
		io.WriteString(w, "x")
	}))
	defer srv.Close()
	b.amont(srv, "http")
	b.dns["c2.test"] = []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	autoriserRelais(t, b.p, "p-i2", urlAutorisee{Schema: "http", Hote: "c2.test", Port: 80, Nom: "a"})
	req, _ := http.NewRequest(http.MethodGet, "http://"+b.p.Lies["http"].String()+"/a?b=c", nil)
	req.Host = "c2.test"
	req.Header.Set("User-Agent", "donnees-volees-"+strings.Repeat("A", 300))
	req.Header.Set("Cookie", "secret=1")
	req.Header.Set("X-Exfil", "secret")
	r, err := (&http.Client{Transport: &http.Transport{DisableKeepAlives: true}}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	mu.Lock()
	defer mu.Unlock()
	if vu.Get("User-Agent") != AgentFixe || vu.Get("Cookie") != "" || vu.Get("X-Exfil") != "" {
		t.Fatalf("en-têtes transmis : %v", vu)
	}
	avant := b.sorties.Load()
	// #4657 : nom final hors motif, jamais autorisé : réponse locale du puits, jamais relayé
	if r, _, err := b.get(t, "http", "c2.test", "/"+strings.Repeat("d", CheminMax)); err == nil && r.StatusCode == 200 {
		t.Fatal("chemin > 1024 relayé")
	}
	if b.sorties.Load() != avant {
		t.Fatal("chemin long : sortie ouverte")
	}
}

func TestCharge20MoSansPicMemoire(t *testing.T) {
	b := nouveauBanc(t, "p-i3")
	b.p.Garde = boucleLocaleAdmise
	b.p.Debit = 1 << 40
	b.p.etats = map[string]*etatPassage{}
	blk := make([]byte, 1<<20)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(TailleMax))
		for i := 0; i < TailleMax/len(blk); i++ {
			w.Write(blk)
		}
	}))
	defer srv.Close()
	b.amont(srv, "http")
	b.dns["gros.test"] = []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	autoriserRelais(t, b.p, "p-i3", urlAutorisee{Schema: "http", Hote: "gros.test", Port: 80, Nom: "g"})
	req, _ := http.NewRequest(http.MethodGet, "http://"+b.p.Lies["http"].String()+"/g", nil)
	req.Host = "gros.test"
	cl := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	runtime.GC()
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	r, err := cl.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	n, _ := io.Copy(io.Discard, r.Body)
	r.Body.Close()
	runtime.ReadMemStats(&m1)
	if n != TailleMax {
		t.Fatalf("%d octets remis", n)
	}
	// Tout le processus (faux serveur, client, puits) : bien en deçà d'une copie de la charge.
	if d := m1.TotalAlloc - m0.TotalAlloc; d > 8<<20 {
		t.Fatalf("%d Mio alloués pour une charge de 20 Mo", d>>20)
	}
	if len(zips(t, b.p, "p-i3")) != 1 {
		t.Fatal("zip absent")
	}
}

func TestUnRelaisALaFois(t *testing.T) {
	b := nouveauBanc(t, "p-seul")
	e := b.p.etat("p-seul")
	ancien := AttenteRelais
	AttenteRelais = 100 * time.Millisecond
	defer func() { AttenteRelais = ancien }()
	libere, entre := make(chan struct{}), make(chan struct{})
	go b.p.relayer(context.Background(), "p-seul", e, func(context.Context, io.Writer) error {
		close(entre)
		<-libere
		return errors.New("fin")
	})
	<-entre
	if _, err := b.p.relayer(context.Background(), "p-seul", e, func(context.Context, io.Writer) error { return nil }); !errors.Is(err, ErrRefuse) {
		t.Fatalf("second relais simultané : %v", err)
	}
	close(libere)
}

func TestEcouteurBorne(t *testing.T) {
	ln, _ := net.Listen("tcp4", "127.0.0.1:0")
	bl := borneN(ln, 2)
	defer bl.Close()
	acceptes := make(chan net.Conn, 4)
	go func() {
		for {
			c, err := bl.Accept()
			if err != nil {
				return
			}
			acceptes <- c
		}
	}()
	var cl []net.Conn
	for i := 0; i < 3; i++ {
		c, _ := net.Dial("tcp4", ln.Addr().String())
		cl = append(cl, c)
	}
	<-acceptes
	<-acceptes
	cl[2].SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := cl[2].Read(make([]byte, 1)); err == nil || errors.Is(err, errDelai(err)) {
		t.Fatalf("3e connexion non fermée : %v", err)
	}
	if ConnexionsMax != 256 {
		t.Fatal("plafond")
	}
}

func errDelai(err error) error {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return err
	}
	return errors.New("autre")
}

func TestHTTPPortOrigineConserve(t *testing.T) {
	srv := serveurCharges(t)
	port := srv.Listener.Addr().(*net.TCPAddr).Port
	b := nouveauBancAvec(t, "p-port", func(b *banc) {
		b.p.Garde = boucleLocaleAdmise
		b.p.PortsAmont["http"] = 1 // jamais joint si le port d'origine est conservé
		b.p.OrigDst = func(net.Conn) (netip.AddrPort, error) {
			return netip.AddrPortFrom(netip.MustParseAddr("93.184.216.34"), uint16(port)), nil
		}
	})
	b.dns["alt.test"] = []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	autoriserRelais(t, b.p, "p-port", urlAutorisee{Schema: "http", Hote: "alt.test", Port: port, Nom: "p"})
	_, c, err := b.getBrut(t, "http", "alt.test", "/p")
	if err != nil || string(c) != "charge /p" {
		t.Fatalf("%v %q", err, c)
	}
	if l := lignes(t, b.p, "p-port"); len(l) != 1 || l[0].Port != port {
		t.Fatalf("%+v", l)
	}
}

func demanderDNS(t *testing.T, b *banc, nom string) {
	t.Helper()
	c, _ := net.Dial("udp4", b.p.Lies["dns-udp"].String())
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	c.Write(requeteDNS(nom, 1))
	if _, err := c.Read(make([]byte, 512)); err != nil {
		t.Fatal(err)
	}
}

// fauxFTP : serveur amont minimal (un passage, mode passif).
func fauxFTP(t *testing.T, charge []byte) int {
	ln, _ := net.Listen("tcp4", "127.0.0.1:0")
	t.Cleanup(func() { ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r := bufio.NewReader(c)
		io.WriteString(c, "220 amont\r\n")
		var dl net.Listener
		for {
			l, err := r.ReadString('\n')
			if err != nil {
				return
			}
			switch v, _, _ := strings.Cut(strings.TrimSpace(l), " "); v {
			case "USER":
				io.WriteString(c, "331 mdp\r\n")
			case "PASS":
				io.WriteString(c, "230 ok\r\n")
			case "TYPE":
				io.WriteString(c, "200 ok\r\n")
			case "PASV":
				dl, _ = net.Listen("tcp4", "127.0.0.1:0")
				p := dl.Addr().(*net.TCPAddr).Port
				fmt.Fprintf(c, "227 Passif (127,0,0,1,%d,%d)\r\n", p>>8, p&0xff)
			case "RETR":
				io.WriteString(c, "150 go\r\n")
				d, err := dl.Accept()
				if err == nil {
					d.Write(charge)
					d.Close()
				}
				dl.Close()
				io.WriteString(c, "226 fini\r\n")
			default:
				io.WriteString(c, "502 non\r\n")
			}
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestFTPPassifBoutEnBout(t *testing.T) {
	for _, long := range []bool{false, true} {
		charge := bytes.Repeat([]byte("ftp-charge-"), 500)
		var pasv atomic.Int64
		var autre atomic.Value
		b := nouveauBancAvec(t, "p-ftp", func(b *banc) {
			b.p.Garde = boucleLocaleAdmise
			b.p.PortsAmont["ftp"] = fauxFTP(t, charge)
			b.dns["ftp.test"] = []netip.Addr{netip.MustParseAddr("127.0.0.1")}
			b.p.OrigDst = func(c net.Conn) (netip.AddrPort, error) {
				if a, _ := autre.Load().(string); c.LocalAddr().String() == a {
					return netip.AddrPortFrom(netip.MustParseAddr(AdresseBanc), uint16(pasv.Load())), nil
				}
				return netip.AddrPort{}, errOrigDst
			}
		})
		autre.Store(b.p.Lies["autre-tcp"].String())
		autoriserRelais(t, b.p, "p-ftp", urlAutorisee{Schema: "ftp", Hote: "ftp.test", Port: 21, Nom: "bin.arm"})
		demanderDNS(t, b, "ftp.test")
		c, err := net.Dial("tcp4", b.p.Lies["ftp"].String())
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(20 * time.Second))
		r := bufio.NewReader(c)
		lire := func() string { l, _ := r.ReadString('\n'); return l }
		lire()
		user := "anonymous"
		if long {
			user = strings.Repeat("u", IdentFTPMax+1)
		}
		for _, cmd := range []string{"USER " + user, "PASS x", "TYPE I"} {
			io.WriteString(c, cmd+"\r\n")
			lire()
		}
		io.WriteString(c, "PASV\r\n")
		l := lire()
		ch := strings.Split(l[strings.IndexByte(l, '(')+1:strings.IndexByte(l, ')')], ",")
		p1, _ := strconv.Atoi(ch[4])
		p2, _ := strconv.Atoi(ch[5])
		pasv.Store(int64(p1<<8 | p2))
		dc, err := net.Dial("tcp4", b.p.Lies["autre-tcp"].String())
		if err != nil {
			t.Fatal(err)
		}
		io.WriteString(c, "RETR /bin.arm\r\n")
		rep := lire()
		if long {
			if !strings.HasPrefix(rep, "550") || b.sorties.Load() != 0 {
				t.Fatalf("identifiant long relayé : %q", rep)
			}
			dc.Close()
			c.Close()
			continue
		}
		if !strings.HasPrefix(rep, "150") {
			t.Fatalf("RETR : %q", rep)
		}
		dc.SetDeadline(time.Now().Add(10 * time.Second))
		recu, _ := io.ReadAll(dc)
		fin := lire()
		c.Close()
		if !bytes.Equal(recu, charge) || !strings.HasPrefix(fin, "226") {
			t.Fatalf("%d octets, %q", len(recu), fin)
		}
		l2 := attendreLignes(t, b.p, "p-ftp", 2)
		var ok bool
		for _, x := range l2 {
			ok = ok || (x.Proto == "ftp" && x.Verdict == "relaye" && x.Octets == int64(len(charge)) && x.Dest == "ftp.test/bin.arm")
		}
		if !ok || len(zips(t, b.p, "p-ftp")) != 1 {
			t.Fatalf("%+v", l2)
		}
	}
}

// fauxTFTP : serveur amont minimal (RRQ, transfert depuis un port neuf).
func fauxTFTP(t *testing.T, charge []byte) int {
	pc, _ := net.ListenPacket("udp4", "127.0.0.1:0")
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 600)
		_, de, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		tr, _ := net.ListenPacket("udp4", "127.0.0.1:0")
		defer tr.Close()
		tr.SetDeadline(time.Now().Add(10 * time.Second))
		for bloc := 1; ; bloc++ {
			d := (bloc - 1) * 512
			f := min(d+512, len(charge))
			tr.WriteTo(append([]byte{0, 3, byte(bloc >> 8), byte(bloc)}, charge[d:f]...), de)
			if _, _, err := tr.ReadFrom(buf); err != nil || f-d < 512 {
				return
			}
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr).Port
}

func TestTFTPBoutEnBout(t *testing.T) {
	b := nouveauBanc(t, "p-tftp")
	b.p.Garde = boucleLocaleAdmise
	charge := bytes.Repeat([]byte("T"), 1300)
	b.p.PortsAmont["tftp"] = fauxTFTP(t, charge)
	b.dns["tftp.test"] = []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	demanderDNS(t, b, "tftp.test")
	autoriserRelais(t, b.p, "p-tftp", urlAutorisee{Schema: "tftp", Hote: "tftp.test", Port: 69, Nom: "mips"})
	c, _ := net.ListenPacket("udp4", "127.0.0.1:0")
	defer c.Close()
	c.SetDeadline(time.Now().Add(20 * time.Second))
	puits := b.p.Lies["tftp"]
	c.WriteTo(append([]byte{0, 1}, "mips\x00octet\x00"...), puits)
	var recu []byte
	buf := make([]byte, 600)
	for {
		n, de, err := c.ReadFrom(buf)
		if err != nil {
			t.Fatalf("lecture : %v (%d octets)", err, len(recu))
		}
		if binary.BigEndian.Uint16(buf) != 3 {
			t.Fatalf("paquet %x", buf[:n])
		}
		recu = append(recu, buf[4:n]...)
		c.WriteTo([]byte{0, 4, buf[2], buf[3]}, de)
		if n < 4+512 {
			break
		}
	}
	if !bytes.Equal(recu, charge) {
		t.Fatalf("%d octets", len(recu))
	}
	l := attendreLignes(t, b.p, "p-tftp", 2)
	if l[1].Proto != "tftp" || l[1].Verdict != "relaye" || l[1].Dest != "tftp.test/mips" || l[1].Octets != 1300 {
		t.Fatalf("%+v", l)
	}
}

// Revue finale #4574 : un puits tué en plein relais laisse .tmp-clair-* (charge EN CLAIR) et .tmp-zip-* ; Lancer les
// purge, sans toucher aux zip finis ni suivre un lien.
func TestLancerPurgeLesTemporaires(t *testing.T) {
	var ch, cible string
	nouveauBancAvec(t, "", func(b *banc) {
		ch = filepath.Join(b.p.Etat, "passages", "20261208000000-deadbeef", "charges")
		if err := os.MkdirAll(ch, 0o750); err != nil {
			t.Fatal(err)
		}
		for _, n := range []string{".tmp-clair-1", ".tmp-zip-2", "abc.zip"} {
			os.WriteFile(filepath.Join(ch, n), []byte("x"), 0o640)
		}
		cible = filepath.Join(t.TempDir(), "hors")
		os.WriteFile(cible, []byte("y"), 0o640)
		os.Symlink(cible, filepath.Join(ch, ".tmp-clair-lien"))
	})
	m, _ := filepath.Glob(filepath.Join(ch, ".tmp-*"))
	if len(m) != 1 || filepath.Base(m[0]) != ".tmp-clair-lien" {
		t.Fatalf("temporaires restants : %v", m)
	}
	if _, err := os.Stat(filepath.Join(ch, "abc.zip")); err != nil {
		t.Fatal("zip fini retiré")
	}
	if _, err := os.Stat(cible); err != nil {
		t.Fatal("cible d'un lien touchée")
	}
}
