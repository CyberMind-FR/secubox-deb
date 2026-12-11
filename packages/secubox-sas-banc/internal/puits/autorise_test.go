package puits

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// #4657 : seuls les téléchargements nommés par la session sont relayés ; sur gk6, fq?t=…, agent/install,
// agent/poll?token=… partaient en clair vers les serveurs de l'attaquant.
func TestRelaisHorsSessionJamaisRelaye(t *testing.T) {
	srv := serveurCharges(t)
	b := nouveauBanc(t, "p-sess")
	b.p.Garde = boucleLocaleAdmise
	b.amont(srv, "http")
	b.dns["c2.test"] = []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	autoriserRelais(t, b.p, "p-sess", urlAutorisee{Schema: "http", Hote: "c2.test", Port: 80, Nom: "x86", Chemin: "/rep/x86"})
	for _, ch := range []string{"/fq?t=abc", "/agent/install", "/agent/agent.sh", "/agent/poll?token=s3cr3t",
		"/x86.sh", "/autre/x86x"} {
		r, c, err := b.getBrut(t, "http", "c2.test", ch)
		if err != nil || r.StatusCode != 404 || strings.Contains(string(c), "charge") {
			t.Fatalf("%s : %v %v %q", ch, err, r, c)
		}
	}
	if b.sorties.Load() != 0 {
		t.Fatalf("%d sortie(s) hors session", b.sorties.Load())
	}
	l := lignes(t, b.p, "p-sess")
	if len(l) != 6 || compter(l, "puits") != 6 || l[0].Raison != RaisonHorsSession {
		t.Fatalf("%+v", l)
	}
	// autre hôte, autre répertoire, requête ajoutée (canal C2 par chemin ou par requête) : refusés ;
	// seul le chemin exact de la session passe (relecture #4657).
	for _, x := range [][2]string{{"autre.test", "/rep/x86"}, {"c2.test", "/x86"}, {"c2.test", "/autre/rep/x86"},
		{"c2.test", "/rep/x86?id=victime"}, {"c2.test", "/rep/x86?"}} {
		if r, _, _ := b.getBrut(t, "http", x[0], x[1]); r == nil || r.StatusCode != 404 {
			t.Fatalf("%v relayé", x)
		}
	}
	_, c, err := b.getBrut(t, "http", "C2.TEST", "/rep/x86")
	if err != nil || string(c) != "charge /rep/x86" {
		t.Fatalf("nom autorisé non relayé : %v %q", err, c)
	}
	if b.sorties.Load() != 1 || len(zips(t, b.p, "p-sess")) != 1 {
		t.Fatal("relais autorisé absent")
	}
}

func TestRelaisHorsSessionCatalogueRemis(t *testing.T) {
	b := nouveauBanc(t, "p-sess-cat")
	d := filepath.Join(b.p.Etat, "passages", "p-sess-cat", "catalogue")
	os.MkdirAll(d, 0o750)
	os.WriteFile(filepath.Join(d, "install"), []byte("CONNU"), 0o640)
	autoriserRelais(t, b.p, "p-sess-cat")
	_, c, err := b.getBrut(t, "http", "c2.test", "/agent/install")
	if err != nil || string(c) != "CONNU" || b.sorties.Load() != 0 {
		t.Fatalf("%v %q", err, c)
	}
	if l := lignes(t, b.p, "p-sess-cat"); l[0].Verdict != "catalogue" || !strings.HasPrefix(l[0].Raison, RaisonHorsSession+";") {
		t.Fatalf("%+v", l)
	}
}

// Échec fermé : liste absente, lien, trop grande, malformée, autre format, trop d'entrées.
func TestListeAutoriseeEchecFerme(t *testing.T) {
	b := nouveauBanc(t, "p-ferme")
	d := b.p.dossier("p-ferme")
	os.MkdirAll(d, 0o750)
	f := filepath.Join(d, FichierAutorise)
	ok := `{"format":"` + FormatAutorise + `","urls":[{"schema":"http","hote":"h.test","port":80,"nom":"a","chemin":"/a"}]}`
	essai := func() bool { return b.p.relaisAutorise("p-ferme", "http", "h.test", 80, "/a") }
	if essai() {
		t.Fatal("absente : autorisé")
	}
	os.WriteFile(f, []byte(ok), 0o640)
	if !essai() || b.p.relaisAutorise("p-ferme", "https", "h.test", 80, "/a") ||
		b.p.relaisAutorise("p-ferme", "http", "h.test", 8080, "/a") || b.p.relaisAutorise(HorsPassage, "http", "h.test", 80, "/a") {
		t.Fatal("correspondance inexacte")
	}
	cible := filepath.Join(t.TempDir(), "vraie")
	os.WriteFile(cible, []byte(ok), 0o640)
	for nom, contenu := range map[string]func(){
		"lien": func() { os.Remove(f); os.Symlink(cible, f) },
		"grande": func() {
			os.Remove(f)
			os.WriteFile(f, append([]byte(ok), bytes.Repeat([]byte(" "), AutoriseMax)...), 0o640)
		},
		"malformé": func() { os.Remove(f); os.WriteFile(f, []byte(ok[:20]), 0o640) },
		"format":   func() { os.Remove(f); os.WriteFile(f, []byte(strings.Replace(ok, "/1", "/9", 1)), 0o640) },
		"dossier":  func() { os.Remove(f); os.Mkdir(f, 0o750) },
		"entrées": func() {
			os.Remove(f)
			u := `{"schema":"http","hote":"h.test","port":80,"nom":"a","chemin":"/a"}`
			os.WriteFile(f, []byte(`{"format":"`+FormatAutorise+`","urls":[`+strings.Repeat(u+",", AutoriseEntreesMax)+u+`]}`), 0o640)
		},
	} {
		contenu()
		if essai() {
			t.Fatalf("%s : autorisé", nom)
		}
		os.RemoveAll(f)
	}
}

func TestTFTPEtFTPHorsSession(t *testing.T) {
	b := nouveauBanc(t, "p-sess-tftp")
	b.p.Garde = boucleLocaleAdmise
	b.dns["tftp.test"] = []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	demanderDNS(t, b, "tftp.test")
	c, _ := net.ListenPacket("udp4", "127.0.0.1:0")
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	c.WriteTo(append([]byte{0, 1}, "mips\x00octet\x00"...), b.p.Lies["tftp"])
	buf := make([]byte, 600)
	if n, _, err := c.ReadFrom(buf); err != nil || buf[1] != 5 {
		t.Fatalf("%v %x", err, buf[:n])
	}
	l := attendreLignes(t, b.p, "p-sess-tftp", 2)
	if x := l[len(l)-1]; x.Proto != "tftp" || x.Verdict != "puits" || x.Raison != RaisonHorsSession || b.sorties.Load() != 0 {
		t.Fatalf("%+v", l)
	}
	if b.p.relaisAutorise("p-sess-tftp", "ftp", "ftp.test", 21, "/bin.arm") {
		t.Fatal("ftp autorisé sans liste")
	}
}

// Relecture #4657 : une redirection depuis une URL autorisée est revérifiée contre la liste à chaque saut.
func TestRedirectionRevérifiéeContreLaListe(t *testing.T) {
	b := nouveauBanc(t, "p-redir")
	b.p.Garde = boucleLocaleAdmise
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			http.Redirect(w, r, "http://suite.test/final.bin", http.StatusFound)
		case "/tiers":
			http.Redirect(w, r, "http://tiers.test/final.bin", http.StatusFound)
		case "/requete":
			http.Redirect(w, r, "http://suite.test/final.bin?id=victime", http.StatusFound)
		default:
			io.WriteString(w, "charge "+r.URL.Path)
		}
	}))
	defer srv.Close()
	b.amont(srv, "http")
	for _, h := range []string{"depart.test", "suite.test", "tiers.test"} {
		b.dns[h] = []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	}
	autoriserRelais(t, b.p, "p-redir",
		urlAutorisee{Schema: "http", Hote: "depart.test", Port: 80, Nom: "ok"},
		urlAutorisee{Schema: "http", Hote: "depart.test", Port: 80, Nom: "tiers"},
		urlAutorisee{Schema: "http", Hote: "depart.test", Port: 80, Nom: "requete"},
		urlAutorisee{Schema: "http", Hote: "suite.test", Port: 80, Nom: "final.bin"})
	_, c, err := b.getBrut(t, "http", "depart.test", "/ok")
	if err != nil || string(c) != "charge /final.bin" {
		t.Fatalf("redirection listée non suivie : %v %q", err, c)
	}
	for _, ch := range []string{"/tiers", "/requete"} {
		avant := b.sorties.Load()
		if r, c, err := b.getBrut(t, "http", "depart.test", ch); err == nil && r.StatusCode == 200 {
			t.Fatalf("%s : redirection hors liste suivie %q", ch, c)
		}
		if b.sorties.Load()-avant != 1 {
			t.Fatalf("%s : %d sorties (seul le premier saut autorisé)", ch, b.sorties.Load()-avant)
		}
	}
}
