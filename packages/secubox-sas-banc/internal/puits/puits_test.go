// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package puits

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Aucun accès Internet : faux résolveur, serveurs httptest en boucle locale, garde élargie à 127.0.0.1 seulement
// quand un test doit joindre son faux serveur.

type banc struct {
	p       *Puits
	sorties atomic.Int64
	dns     map[string][]netip.Addr
}

func nouveauBanc(t *testing.T, passage string) *banc { return nouveauBancAvec(t, passage, nil) }

// nouveauBancAvec : prep règle le puits AVANT Lancer (aucune écriture concurrente des goroutines d'écoute).
func nouveauBancAvec(t *testing.T, passage string, prep func(*banc)) *banc {
	t.Helper()
	b := &banc{dns: map[string][]netip.Addr{}}
	p := Nouveau("127.0.0.1", t.TempDir(), t.TempDir())
	p.Ports = Ports{}
	p.Resoudre = func(_ context.Context, h string) ([]netip.Addr, error) {
		if a, ok := b.dns[h]; ok {
			return a, nil
		}
		return nil, errors.New("NXDOMAIN")
	}
	p.Composer = func(ctx context.Context, ip netip.Addr, port int) (net.Conn, error) {
		b.sorties.Add(1)
		var d net.Dialer
		return d.DialContext(ctx, "tcp4", netip.AddrPortFrom(ip, uint16(port)).String())
	}
	p.ComposerUDP = func() (net.PacketConn, error) {
		b.sorties.Add(1)
		return net.ListenPacket("udp4", "127.0.0.1:0")
	}
	if passage != "" {
		os.WriteFile(filepath.Join(p.Run, "passage"), []byte(passage+"\n"), 0o644)
	}
	b.p = p
	if prep != nil {
		prep(b)
	}
	if err := p.Lancer(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Fermer)
	return b
}

// boucleLocaleAdmise : garde des tests de relais (127.0.0.1 = le faux serveur « public »), le reste inchangé.
func boucleLocaleAdmise(a netip.Addr) bool {
	return a == netip.MustParseAddr("127.0.0.1") || Permise(a)
}

func (b *banc) amont(srv *httptest.Server, schema string) {
	u := srv.Listener.Addr().(*net.TCPAddr)
	b.p.PortsAmont[schema] = u.Port
}

// autoriserRelais : ajoute des URL à la liste du passage (#4657), comme l'orchestrateur l'écrit avant le clone.
func autoriserRelais(t *testing.T, p *Puits, id string, us ...urlAutorisee) {
	t.Helper()
	for i := range us {
		if us[i].Chemin == "" { // chemin par défaut : la charge à la racine, comme l'écrit l'orchestrateur
			us[i].Chemin = "/" + us[i].Nom
		}
	}
	d := p.dossier(id)
	os.MkdirAll(d, 0o750)
	l := listeAutorisee{Format: FormatAutorise}
	if b, err := os.ReadFile(filepath.Join(d, FichierAutorise)); err == nil {
		json.Unmarshal(b, &l)
	}
	l.URLs = append(l.URLs, us...)
	b, _ := json.Marshal(l)
	if err := os.WriteFile(filepath.Join(d, FichierAutorise), b, 0o640); err != nil {
		t.Fatal(err)
	}
}

// get : requête HTTP au puits, AUTORISÉE d'abord (hôte, port 80, nom final) : les tests de relais d'avant #4657.
// getBrut : sans autorisation.
func (b *banc) get(t *testing.T, ecouteur, hote, chemin string) (*http.Response, []byte, error) {
	t.Helper()
	if id := b.p.Passage(); id != HorsPassage {
		h := hote
		if x, _, err := net.SplitHostPort(hote); err == nil {
			h = x
		}
		h = strings.Trim(h, "[]")
		autoriserRelais(t, b.p, id, urlAutorisee{Schema: "http", Hote: h, Port: 80, Nom: nomFinal(chemin),
			Chemin: cheminNormal(strings.SplitN(chemin, "?", 2)[0])})
	}
	return b.getBrut(t, ecouteur, hote, chemin)
}

func (b *banc) getBrut(t *testing.T, ecouteur, hote, chemin string) (*http.Response, []byte, error) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, "http://"+b.p.Lies[ecouteur].String()+chemin, nil)
	req.Host = hote
	cl := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 60 * time.Second}
	r, err := cl.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer r.Body.Close()
	c, err := io.ReadAll(r.Body)
	return r, c, err
}

func lignes(t *testing.T, p *Puits, id string) []Ligne {
	t.Helper()
	f, err := os.Open(filepath.Join(p.Etat, "passages", id, "flux.jsonl"))
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []Ligne
	s := bufio.NewScanner(f)
	for s.Scan() {
		var l Ligne
		if err := json.Unmarshal(s.Bytes(), &l); err != nil {
			t.Fatalf("ligne illisible %q", s.Text())
		}
		out = append(out, l)
	}
	return out
}

func attendreLignes(t *testing.T, p *Puits, id string, n int) []Ligne {
	t.Helper()
	for i := 0; i < 100; i++ {
		if l := lignes(t, p, id); len(l) >= n {
			return l
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("moins de %d lignes : %+v", n, lignes(t, p, id))
	return nil
}

func compter(l []Ligne, verdict string) int {
	n := 0
	for _, x := range l {
		if x.Verdict == verdict {
			n++
		}
	}
	return n
}

func zips(t *testing.T, p *Puits, id string) []string {
	m, _ := filepath.Glob(filepath.Join(p.Etat, "passages", id, "charges", "*.zip"))
	return m
}

func requeteDNS(nom string, qtype uint16) []byte {
	b := []byte{0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, l := range strings.Split(nom, ".") {
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	return append(b, 0, byte(qtype>>8), byte(qtype), 0, 1)
}

func TestDNSMentToujours(t *testing.T) {
	puits := netip.MustParseAddr(AdresseBanc)
	for _, nom := range []string{"exemple.com", "c2.mal.example", "google.com", "a.b.c.d.e"} {
		rep, lu, err := RepondreDNS(requeteDNS(nom, 1), puits)
		if err != nil || lu != nom {
			t.Fatalf("%s : %v %q", nom, err, lu)
		}
		if rep[0] != 0x12 || rep[1] != 0x34 || rep[2]&0x80 == 0 || binary.BigEndian.Uint16(rep[6:8]) != 1 {
			t.Fatalf("%s : en-tête %x", nom, rep[:12])
		}
		if !bytes.Equal(rep[len(rep)-4:], []byte{10, 101, 0, 1}) {
			t.Fatalf("%s : réponse %v", nom, rep[len(rep)-4:])
		}
	}
	// AAAA : NOERROR sans réponse (pas d'IPv6 vers le vrai monde).
	rep, _, _ := RepondreDNS(requeteDNS("exemple.com", 28), puits)
	if binary.BigEndian.Uint16(rep[6:8]) != 0 || rep[3]&0x0f != 0 {
		t.Fatalf("AAAA : %x", rep[:12])
	}
	// De bout en bout sur l'écouteur UDP et TCP : répond l'adresse du puits, journalise, ne sort jamais.
	b := nouveauBanc(t, "p-dns")
	c, err := net.Dial("udp4", b.p.Lies["dns-udp"].String())
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(5 * time.Second))
	c.Write(requeteDNS("mal.example", 1))
	buf := make([]byte, 512)
	n, err := c.Read(buf)
	if err != nil || !bytes.Equal(buf[n-4:n], []byte{127, 0, 0, 1}) {
		t.Fatalf("udp : %v %v", err, buf[:n])
	}
	ct, err := net.Dial("tcp4", b.p.Lies["dns-tcp"].String())
	if err != nil {
		t.Fatal(err)
	}
	q := requeteDNS("autre.example", 1)
	ct.Write(append([]byte{0, byte(len(q))}, q...))
	ct.SetDeadline(time.Now().Add(5 * time.Second))
	n, err = io.ReadAtLeast(ct, buf, 2+len(q)+16)
	if err != nil || !bytes.Equal(buf[n-4:n], []byte{127, 0, 0, 1}) {
		t.Fatalf("tcp : %v %v", err, buf[:n])
	}
	l := attendreLignes(t, b.p, "p-dns", 2)
	if l[0].Proto != "dns" || l[0].Dest != "mal.example" || l[0].Verdict != "puits" {
		t.Fatalf("journal : %+v", l)
	}
	if b.sorties.Load() != 0 {
		t.Fatal("le DNS du puits a ouvert une sortie")
	}
}

func serveurCharges(t *testing.T) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "charge %s", r.URL.Path)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestRelaisQuotaCinqCharges(t *testing.T) {
	b := nouveauBanc(t, "p-quota")
	b.p.Garde = boucleLocaleAdmise
	srv := serveurCharges(t)
	b.amont(srv, "http")
	b.dns["mal.test"] = []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	for i := 1; i <= ChargesMax; i++ {
		r, c, err := b.get(t, "http", "mal.test", "/bin"+strconv.Itoa(i))
		if err != nil || r.StatusCode != 200 || string(c) != "charge /bin"+strconv.Itoa(i) {
			t.Fatalf("charge %d : %v %v %q", i, err, r, c)
		}
	}
	avant := b.sorties.Load()
	if _, _, err := b.get(t, "http", "mal.test", "/bin6"); err == nil {
		t.Fatal("6e charge : une réponse a été remise")
	}
	if b.sorties.Load() != avant {
		t.Fatal("6e charge relayée hors quota")
	}
	l := lignes(t, b.p, "p-quota")
	if compter(l, "relaye") != 5 || compter(l, "refuse") != 1 || len(zips(t, b.p, "p-quota")) != 5 {
		t.Fatalf("journal %+v zips %v", l, zips(t, b.p, "p-quota"))
	}
	if l[0].Proto != "http" || l[0].Dest != "mal.test/bin1" || l[0].Port != 80 || l[0].Octets != int64(len("charge /bin1")) {
		t.Fatalf("ligne : %+v", l[0])
	}
}

func TestRelaisRefuseAuDelaDe20Mo(t *testing.T) {
	for _, annonce := range []bool{true, false} {
		b := nouveauBanc(t, "p-gros")
		b.p.Garde = boucleLocaleAdmise
		b.p.Debit = 1 << 40 // le test vise la coupure, pas le débit
		b.p.etats = map[string]*etatPassage{}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if annonce {
				w.Header().Set("Content-Length", strconv.Itoa(TailleMax+1))
			}
			blk := make([]byte, 1<<20)
			for i := 0; i <= TailleMax/len(blk); i++ {
				if _, err := w.Write(blk); err != nil {
					return
				}
				if !annonce {
					w.(http.Flusher).Flush()
				}
			}
		}))
		b.amont(srv, "http")
		b.dns["gros.test"] = []netip.Addr{netip.MustParseAddr("127.0.0.1")}
		if _, _, err := b.get(t, "http", "gros.test", "/x"); err == nil {
			t.Fatalf("annonce=%v : charge > 20 Mo remise", annonce)
		}
		srv.Close()
		l := lignes(t, b.p, "p-gros")
		if len(l) != 1 || l[0].Verdict != "refuse" || len(zips(t, b.p, "p-gros")) != 0 {
			t.Fatalf("annonce=%v : %+v", annonce, l)
		}
		// Juste 20 Mo : relayé.
		srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Write(make([]byte, TailleMax))
		}))
		b.amont(srv2, "http")
		_, c, err := b.get(t, "http", "gros.test", "/y")
		srv2.Close()
		if err != nil || len(c) != TailleMax {
			t.Fatalf("20 Mo pile : %v %d", err, len(c))
		}
	}
}

func TestRelaisDebitUnMoParSeconde(t *testing.T) {
	if DebitMax != 1<<20 {
		t.Fatal("débit du banc : 1 Mo/s")
	}
	b := nouveauBanc(t, "p-debit")
	b.p.Garde = boucleLocaleAdmise
	taille := 3 << 19 // 1,5 Mo
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(make([]byte, taille)) }))
	defer srv.Close()
	b.amont(srv, "http")
	b.dns["lent.test"] = []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	t0 := time.Now()
	_, c, err := b.get(t, "http", "lent.test", "/z")
	d := time.Since(t0)
	if err != nil || len(c) != taille {
		t.Fatal(err)
	}
	if d < 1400*time.Millisecond {
		t.Fatalf("1,5 Mo en %v : débit au-delà de 1 Mo/s", d)
	}
}

func TestAcceptantJournaliseSansRelayer(t *testing.T) {
	b := nouveauBanc(t, "p-acc")
	c, err := net.Dial("tcp4", b.p.Lies["autre-tcp"].String())
	if err != nil {
		t.Fatal(err)
	}
	c.Write([]byte("EHLO spam\r\nNICK robot\r\n"))
	c.Close()
	u, _ := net.Dial("udp4", b.p.Lies["autre-udp"].String())
	u.Write(bytes.Repeat([]byte{0xff}, 100))
	u.Close()
	// TFTP en écriture et FTP STOR : au puits aussi.
	tu, _ := net.Dial("udp4", b.p.Lies["tftp"].String())
	tu.Write(append([]byte{0, 2}, "x\x00octet\x00"...))
	tu.Close()
	l := attendreLignes(t, b.p, "p-acc", 3)
	vus := map[string]Ligne{}
	for _, x := range l {
		vus[x.Proto] = x
		if x.Verdict != "puits" {
			t.Fatalf("verdict : %+v", x)
		}
	}
	// #4666 Partie B : sous IP_RECVORIGDSTADDR (TPROXY) la destination d'origine est désormais connue (ici l'écouteur
	// « autre » en boucle locale) ; sur un noyau sans l'option, elle reste « inconnu ». Les deux sont admis. Le
	// datagramme non-KRPC reste au puits, aucune sortie.
	destUDP := vus["udp"].Dest
	if vus["tcp"].Octets != int64(len("EHLO spam\r\nNICK robot\r\n")) || vus["udp"].Octets != 100 ||
		(destUDP != "inconnu" && destUDP != b.p.Lies["autre-udp"].String()) {
		t.Fatalf("journal : %+v", l)
	}
	if b.sorties.Load() != 0 {
		t.Fatalf("%d sortie(s) pour des flux non téléchargement", b.sorties.Load())
	}
}

// dechiffrerAE : lecture indépendante (même algorithme que zipae.py) pour vérifier ce qu'écrit le puits.
func dechiffrerAE(t *testing.T, z []byte) (string, []byte) {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(z), int64(len(z)))
	if err != nil || len(zr.File) != 1 {
		t.Fatalf("zip : %v", err)
	}
	f := zr.File[0]
	if f.Method != 99 || !bytes.Contains(f.Extra, []byte{0x01, 0x99, 7, 0, 2, 0, 'A', 'E', 3, 0, 0}) {
		t.Fatalf("pas AE-2 AES-256 : méthode %d extra %x", f.Method, f.Extra)
	}
	rc, _ := f.OpenRaw()
	brut, _ := io.ReadAll(rc)
	sel, pwv, chiffre, mac := brut[:16], brut[16:18], brut[18:len(brut)-10], brut[len(brut)-10:]
	k := pbkdf2SHA1([]byte("infected"), sel, 1000, 66)
	if !bytes.Equal(k[64:], pwv) {
		t.Fatal("vérificateur de mot de passe")
	}
	m := hmac.New(sha1.New, k[32:64])
	m.Write(chiffre)
	if !bytes.Equal(m.Sum(nil)[:10], mac) {
		t.Fatal("HMAC")
	}
	bc, _ := aes.NewCipher(k[:32])
	clair := make([]byte, len(chiffre))
	var ctr, flux [16]byte
	for i := 0; i < len(chiffre); i += 16 {
		binary.LittleEndian.PutUint64(ctr[:8], uint64(i/16+1))
		bc.Encrypt(flux[:], ctr[:])
		for j := i; j < i+16 && j < len(chiffre); j++ {
			clair[j] = chiffre[j] ^ flux[j-i]
		}
	}
	return f.Name, clair
}

func TestZipInfectedRelisible(t *testing.T) {
	b := nouveauBanc(t, "p-zip")
	clair := append([]byte("\x7fELF"), bytes.Repeat([]byte("mirai"), 1000)...)
	c, err := b.p.relayer(context.Background(), "p-zip", b.p.etat("p-zip"), func(_ context.Context, w io.Writer) error {
		_, err := w.Write(clair)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	remis, _ := io.ReadAll(c.f)
	c.fermer()
	if !bytes.Equal(remis, clair) {
		t.Fatal("charge remise différente")
	}
	s := sha256.Sum256(clair)
	h := hex.EncodeToString(s[:])
	if c.sha != h {
		t.Fatal("empreinte")
	}
	if m, _ := filepath.Glob(filepath.Join(b.p.Etat, "passages", "p-zip", "charges", ".tmp-*")); len(m) != 0 {
		t.Fatalf("temporaires restants : %v", m)
	}
	chemin := filepath.Join(b.p.Etat, "passages", "p-zip", "charges", h+".zip")
	z, err := os.ReadFile(chemin)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(z, []byte("mirai")) {
		t.Fatal("clair présent dans le zip")
	}
	nom, lu := dechiffrerAE(t, z)
	if nom != h || !bytes.Equal(lu, clair) {
		t.Fatal("contenu relu différent")
	}
	// Croisement avec le lecteur Python du dépôt (sas_analyse/zipae.py), s'il est disponible.
	_, ici, _, _ := runtime.Caller(0)
	racine := filepath.Join(filepath.Dir(ici), "..", "..", "..", "secubox-sas-analyse")
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 absent")
	}
	cmd := exec.Command(py, "-I", "-c", "import sys; sys.path.insert(0, sys.argv[1]); from sas_analyse import zipae; "+
		"n, c = zipae.lire(open(sys.argv[2], 'rb').read()); import hashlib; print(n, hashlib.sha256(c).hexdigest())", racine, chemin)
	out, err := cmd.CombinedOutput()
	if err != nil {
		if strings.Contains(string(out), "ModuleNotFoundError") {
			t.Skipf("zipae.py non importable : %s", out)
		}
		t.Fatalf("zipae.py : %v %s", err, out)
	}
	if strings.TrimSpace(string(out)) != h+" "+h {
		t.Fatalf("zipae.py relit %q", out)
	}
}

func TestEcoutesLieesAuPuitsSeulement(t *testing.T) {
	if AdresseBanc != "10.101.0.1" || PortsBanc != (Ports{DNS: 15353, HTTP: 18080, HTTPS: 18443, FTP: 12121, TFTP: 16969, Autre: 19999}) {
		t.Fatal("adresse ou ports du banc changés (contrat Tâche 1)")
	}
	b := nouveauBanc(t, "")
	attendus := []string{"dns-udp", "dns-tcp", "http", "https", "ftp", "tftp", "autre-tcp", "autre-udp"}
	if len(b.p.Lies) != len(attendus) {
		t.Fatalf("écouteurs : %v", b.p.Lies)
	}
	for _, n := range attendus {
		a, ok := b.p.Lies[n]
		if !ok {
			t.Fatalf("%s absent", n)
		}
		ap := netip.MustParseAddrPort(a.String())
		if ap.Addr() != netip.MustParseAddr("127.0.0.1") {
			t.Fatalf("%s lié à %s", n, a)
		}
	}
	for _, mauvaise := range []string{"", "0.0.0.0", "::", "[::]", "tout"} {
		p := Nouveau(mauvaise, t.TempDir(), t.TempDir())
		p.Ports = Ports{}
		if err := p.Lancer(); !errors.Is(err, ErrAdresseEcoute) {
			p.Fermer()
			t.Fatalf("%q accepté : %v", mauvaise, err)
		}
		if _, err := os.Stat(filepath.Join(p.Run, "puits-pret")); err == nil {
			t.Fatalf("%q : puits-pret posé", mauvaise)
		}
	}
}

func TestRelaisRefuseAdressesPrivees(t *testing.T) {
	for _, s := range []string{"10.101.0.7", "10.1.2.3", "192.168.1.1", "172.16.5.5", "127.0.0.1", "169.254.1.1",
		"100.64.0.1", "224.0.0.251", "255.255.255.255", "0.0.0.0", "::1", "fe80::1", "fd00::1", "::ffff:10.0.0.1"} {
		if Permise(netip.MustParseAddr(s)) {
			t.Fatalf("%s permise", s)
		}
	}
	if !Permise(netip.MustParseAddr("93.184.216.34")) {
		t.Fatal("adresse publique refusée")
	}
	b := nouveauBanc(t, "p-prive")
	b.dns["prive.test"] = []netip.Addr{netip.MustParseAddr("192.168.0.9")}
	b.dns["melange.test"] = []netip.Addr{netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("10.0.0.1")}
	b.dns["banc.test"] = []netip.Addr{netip.MustParseAddr("10.101.0.1")}
	for _, h := range []string{"10.0.0.5", "192.168.1.1", "127.0.0.1", "169.254.169.254", "100.64.1.1", "10.101.0.1",
		"224.0.0.1", "prive.test", "melange.test", "banc.test", "localhost", "[::1]"} {
		if _, _, err := b.get(t, "http", h, "/x"); err == nil {
			t.Fatalf("%s : réponse remise", h)
		}
	}
	if b.sorties.Load() != 0 {
		t.Fatalf("%d sortie(s) vers une adresse privée", b.sorties.Load())
	}
	if l := lignes(t, b.p, "p-prive"); len(l) != 12 || compter(l, "refuse") != 12 {
		t.Fatalf("journal : %+v", l)
	}
	// Par redirection : le premier saut (faux serveur public) est joint, le second jamais.
	b.p.Garde = boucleLocaleAdmise
	for _, loc := range []string{"http://10.0.0.5/y", "http://prive.test/y", "http://192.168.1.1:8080/y", "ftp://1.2.3.4/y",
		"http://[fd00::1]/y"} {
		b.p.etats = map[string]*etatPassage{} // quota remis : on vise la garde, pas le quota
		srv := httptest.NewServer(http.RedirectHandler(loc, http.StatusFound))
		b.amont(srv, "http")
		b.dns["redir.test"] = []netip.Addr{netip.MustParseAddr("127.0.0.1")}
		avant := b.sorties.Load()
		if _, _, err := b.get(t, "http", "redir.test", "/r"); err == nil {
			t.Fatalf("redirection %s suivie", loc)
		}
		if b.sorties.Load()-avant != 1 {
			t.Fatalf("redirection %s : %d sorties", loc, b.sorties.Load()-avant)
		}
		srv.Close()
	}
	// La garde du connect refuse aussi une adresse privée (défense en profondeur).
	p := Nouveau("127.0.0.1", t.TempDir(), t.TempDir())
	p.init()
	if _, err := p.composerReel(context.Background(), netip.MustParseAddr("127.0.0.1"), 80); !errors.Is(err, ErrRefuse) {
		t.Fatalf("composerReel vers 127.0.0.1 : %v", err)
	}
}

func TestPostJamaisRelaye(t *testing.T) {
	b := nouveauBanc(t, "p-post")
	b.p.Garde = boucleLocaleAdmise
	b.dns["c2.test"] = []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	srv := serveurCharges(t)
	b.amont(srv, "http")
	cl := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	for _, m := range []string{"POST", "PUT", "DELETE", "PATCH", "GET"} {
		req, _ := http.NewRequest(m, "http://"+b.p.Lies["http"].String()+"/exfil", strings.NewReader("secret=1"))
		req.Host = "c2.test"
		r, err := cl.Do(req)
		if err != nil {
			t.Fatalf("%s : %v", m, err)
		}
		c, _ := io.ReadAll(r.Body)
		r.Body.Close()
		if string(c) != "OK\n" {
			t.Fatalf("%s : %q", m, c)
		}
	}
	if b.sorties.Load() != 0 {
		t.Fatalf("%d sortie(s) pour des requêtes à corps", b.sorties.Load())
	}
	l := lignes(t, b.p, "p-post")
	if len(l) != 5 || compter(l, "puits") != 5 || l[0].Octets != int64(len("secret=1")) || !strings.HasPrefix(l[0].Dest, "POST?c2.test/exfil") {
		t.Fatalf("journal : %+v", l)
	}
}

func TestPuitsPretApresEcoutes(t *testing.T) {
	occupe, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupe.Close()
	p := Nouveau("127.0.0.1", t.TempDir(), t.TempDir())
	p.Ports = Ports{Autre: occupe.Addr().(*net.TCPAddr).Port}
	pret := filepath.Join(p.Run, "puits-pret")
	os.WriteFile(pret, []byte("ancien\n"), 0o644) // reste d'un arrêt brutal
	if err := p.Lancer(); err == nil {
		p.Fermer()
		t.Fatal("lancé malgré un port occupé")
	}
	if _, err := os.Stat(pret); err == nil {
		t.Fatal("puits-pret présent alors qu'un écouteur manque")
	}
	b := nouveauBanc(t, "")
	pret = filepath.Join(b.p.Run, "puits-pret")
	if _, err := os.Stat(pret); err != nil {
		t.Fatal("puits-pret absent après les 6 écouteurs")
	}
	b.p.Fermer()
	if _, err := os.Stat(pret); err == nil {
		t.Fatal("puits-pret encore présent à l'arrêt")
	}
}

func TestSansPassageAucunRelais(t *testing.T) {
	for _, contenu := range []string{"", "../etc", "hors-passage", "a/b", strings.Repeat("x", 80)} {
		b := nouveauBanc(t, "")
		if contenu != "" {
			os.WriteFile(filepath.Join(b.p.Run, "passage"), []byte(contenu), 0o644)
		}
		b.p.Garde = boucleLocaleAdmise
		srv := serveurCharges(t)
		b.amont(srv, "http")
		b.dns["mal.test"] = []netip.Addr{netip.MustParseAddr("127.0.0.1")}
		r, _, err := b.get(t, "http", "mal.test", "/bin")
		if err != nil || r.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("%q : %v %v", contenu, err, r)
		}
		if b.sorties.Load() != 0 {
			t.Fatalf("%q : relayé sans passage", contenu)
		}
		l := lignes(t, b.p, HorsPassage)
		if len(l) != 1 || l[0].Verdict != "puits" || len(zips(t, b.p, HorsPassage)) != 0 {
			t.Fatalf("%q : %+v", contenu, l)
		}
	}
}

func TestRelaisHTTPSTermineParLePuits(t *testing.T) {
	b := nouveauBanc(t, "p-tls")
	b.p.Garde = boucleLocaleAdmise
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "tls "+r.Host+r.URL.Path)
	}))
	defer srv.Close()
	b.amont(srv, "https")
	b.dns["sur.test"] = []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	cl := &http.Client{Transport: &http.Transport{DisableKeepAlives: true,
		TLSClientConfig: &tls.Config{ServerName: "sur.test", InsecureSkipVerify: true}}} //nolint:gosec // clone sans racine
	autoriserRelais(t, b.p, "p-tls", urlAutorisee{Schema: "https", Hote: "sur.test", Port: 443, Nom: "x.sh", Chemin: "/x.sh"})
	req, _ := http.NewRequest(http.MethodGet, "https://"+b.p.Lies["https"].String()+"/x.sh", nil)
	req.Host = "sur.test"
	r, err := cl.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := io.ReadAll(r.Body)
	r.Body.Close()
	if !strings.HasPrefix(string(c), "tls sur.test") || r.TLS.PeerCertificates[0].Subject.CommonName != "puits" {
		t.Fatalf("%q", c)
	}
	l := lignes(t, b.p, "p-tls")
	if len(l) != 1 || l[0].Proto != "https" || l[0].Port != 443 || l[0].Verdict != "relaye" || len(zips(t, b.p, "p-tls")) != 1 {
		t.Fatalf("%+v", l)
	}
}
