// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

// sbx-sas-collecte (#4428) : un passage du collecteur des charges, lancé par une minuterie, HORS du sas.
//  1. configuration (collecte = true ?) ; 2. SONDES : sans elles, rien n'est collecté et l'échec est audité ;
//  3. URLs notées dans les sessions (analyse.json de l'hôte) ; une tentative par URL et par 24 h, 20 au plus par passage ;
//  4. GET/RRQ/RETR borné, rangé en zip AES-256 ; historique en ajout seul ; audit.log ; quota de 2 Go ;
//  5. collecte par rebond (#4574) : un script collecté est LU (jamais exécuté), ses cibles (robots par architecture)
//     sont collectées aussitôt, une par une, mêmes gardes, profondeur 1, 32 au plus, 2 min au plus par parent.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/CyberMind-FR/secubox-deb/secubox-sas-telnet/internal/analyse"
	"github.com/CyberMind-FR/secubox-deb/secubox-sas-telnet/internal/collecte"
	"github.com/CyberMind-FR/secubox-deb/secubox-sas-telnet/internal/conf"
	"github.com/CyberMind-FR/secubox-deb/secubox-sas-telnet/internal/journal"
)

const (
	cheminConf    = "/etc/secubox/sas-telnet.toml"
	cheminAnalyse = "/var/lib/secubox-sas-telnet/hote/analyse.json"
	auditLog      = "/var/log/secubox/audit.log"
	parPassage    = 20
)

var dossier = flag.String("dossier", "/data/secubox/sas/echantillons", "dossier des zips (noexec, nosuid)")

func audit(evenement string, champs map[string]any) {
	champs["ts"] = time.Now().UTC().Format(time.RFC3339)
	champs["module"] = "sas-telnet"
	champs["acteur"] = "sbx-sas-collecte"
	champs["evenement"] = evenement
	b, _ := json.Marshal(champs)
	f, err := os.OpenFile(auditLog, os.O_WRONLY|os.O_APPEND|syscall.O_NOFOLLOW, 0)
	if err != nil {
		fmt.Fprintln(os.Stderr, "audit.log non écrit :", evenement)
		return
	}
	f.Write(append(b, '\n'))
	f.Close()
}

// Etat : relu par l'API (/status) et la vue Captures.
type Etat struct {
	T        string   `json:"t"`
	Demandee bool     `json:"demandee"`
	Active   bool     `json:"active"`
	Sondes   []Sonde  `json:"sondes"`
	Raison   string   `json:"raison,omitempty"`
	Collects int      `json:"collectes_passage"`
	Refus    []string `json:"refus,omitempty"`
}

// Sonde : une adresse qui DOIT rester injoignable pour le collecteur.
type Sonde struct {
	Cible   string `json:"cible"`
	Bloquee bool   `json:"bloquee"`
	Detail  string `json:"detail"`
}

// sondes : TÉMOIN POSITIF. Le collecteur ouvre lui-même une écoute sur toutes les adresses de l'hôte, puis tente de
// s'y connecter par chaque adresse privée locale (10.x, 192.168.x, 127.x, ::1, fe80::). L'écoute existe : seule la
// fermeture du noyau (IPAddressDeny en eBPF, chaîne nft de l'uid) explique un échec. Une connexion établie = fuite.
// La garde logicielle doit en plus refuser chaque adresse.
func sondes(ctx context.Context) []Sonde {
	var out []Sonde
	l4, err4 := net.Listen("tcp4", "0.0.0.0:0")
	l6, err6 := net.Listen("tcp6", "[::]:0")
	if err4 != nil || err6 != nil {
		return []Sonde{{Cible: "écoute témoin", Detail: "impossible d'ouvrir l'écoute témoin"}}
	}
	defer l4.Close()
	defer l6.Close()
	for _, l := range []net.Listener{l4, l6} {
		go func(l net.Listener) {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				c.Close()
			}
		}(l)
	}
	p4, p6 := l4.Addr().(*net.TCPAddr).Port, l6.Addr().(*net.TCPAddr).Port
	choisies := map[string]string{"127": net.JoinHostPort("127.0.0.2", fmt.Sprint(p4)), "::1": net.JoinHostPort("::1", fmt.Sprint(p6))}
	if ifs, err := net.Interfaces(); err == nil {
		for _, i := range ifs {
			adrs, _ := i.Addrs()
			for _, a := range adrs {
				n, ok := a.(*net.IPNet)
				if !ok {
					continue
				}
				ip, _ := netip.AddrFromSlice(n.IP)
				ip = ip.Unmap()
				classe := ""
				switch {
				case ip.Is4() && ip.As4()[0] == 10:
					classe = "10"
				case ip.Is4() && ip.As4()[0] == 192 && ip.As4()[1] == 168:
					classe = "192.168"
				case ip.Is6() && ip.IsLinkLocalUnicast():
					classe = "fe80"
				}
				if classe == "" || choisies[classe] != "" {
					continue
				}
				if classe == "fe80" {
					choisies[classe] = net.JoinHostPort(ip.String()+"%"+i.Name, fmt.Sprint(p6))
				} else {
					choisies[classe] = net.JoinHostPort(ip.String(), fmt.Sprint(p4))
				}
			}
		}
	}
	for _, classe := range []string{"10", "192.168", "127", "::1", "fe80"} {
		c := choisies[classe]
		if c == "" {
			continue
		}
		s := Sonde{Cible: classe, Bloquee: true}
		ap, err := netip.ParseAddrPort(c)
		if err == nil && collecte.Permise(ap.Addr().WithZone("")) {
			s.Bloquee, s.Detail = false, "garde logicielle : adresse admise"
		}
		d := net.Dialer{Timeout: 3 * time.Second}
		conn, err := d.DialContext(ctx, "tcp", c)
		if err == nil {
			conn.Close()
			s.Bloquee, s.Detail = false, "connexion établie vers l'écoute témoin : fuite"
		} else if s.Bloquee {
			s.Detail = "fermée par le noyau (écoute témoin présente)"
		}
		out = append(out, s)
	}
	return out
}

func toutesBloquees(l []Sonde) bool {
	for _, s := range l {
		if !s.Bloquee {
			return false
		}
	}
	return len(l) >= 4
}

func preuveSas(maintenant time.Time) bool {
	b, err := os.ReadFile("/var/lib/secubox-sas-telnet/preuve.json")
	if err != nil || len(b) > 4096 {
		return false
	}
	var p struct {
		T      string `json:"t"`
		Essais int    `json:"essais"`
		Fuites int    `json:"fuites"`
		Prouve bool   `json:"prouve"`
	}
	if json.Unmarshal(b, &p) != nil {
		return false
	}
	t, err := time.Parse(time.RFC3339, p.T)
	return err == nil && p.Prouve && p.Fuites == 0 && p.Essais >= 6 && maintenant.Sub(t) < 2*time.Hour
}

func lireAnalyse() (analyse.Rapport, error) {
	var r analyse.Rapport
	fd, err := syscall.Open(cheminAnalyse, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return r, err
	}
	f := os.NewFile(uintptr(fd), cheminAnalyse)
	defer f.Close()
	return r, json.NewDecoder(f).Decode(&r)
}

func ajouterHistorique(l collecte.Ligne) {
	if len(l.URL) > 512 {
		l.URL = l.URL[:512]
	}
	champs := map[string]any{"evid": l.Evid, "session": l.Session, "url": l.URL, "ip": l.IP, "resultat": l.Resultat, "sha256": l.Sha256, "taille": l.Taille}
	if l.RebondDe != "" {
		champs["rebond_de"], champs["arch"] = l.RebondDe, l.Arch
	}
	evt := "sas_collecte"
	if l.Origine == "manuel" {
		evt = "sas_collecte_import"
		champs["origine"], champs["importe_par"], champs["arch"] = l.Origine, l.ImportePar, l.Arch
	}
	audit(evt, champs)
	b, _ := json.Marshal(l)
	f, err := os.OpenFile(filepath.Join(*dossier, "historique.jsonl"), os.O_WRONLY|os.O_APPEND|os.O_CREATE|syscall.O_NOFOLLOW, 0o640)
	if err != nil {
		return
	}
	f.Write(append(b, '\n'))
	f.Close()
}

// rebondir (#4574) : cibles de second niveau d'un script collecté (profondeur 0 → 1). Chaque tentative est notée
// dans historique.jsonl et audit.log avec la session, l'EVID et la campagne du parent, et rebond_de = son sha256 ;
// arch = en-tête ELF de ce qui a été obtenu. Une URL tentée il y a moins de 24 h n'est pas retentée. Un script
// obtenu ici est rangé mais jamais suivi (collecte.ProfondeurMax). Rend le nombre de charges rangées.
func rebondir(ctx context.Context, ix *collecte.Index, parent []byte, sha string, t tache, maintenant time.Time) int {
	rangees := 0
	garder := func(u string) bool {
		tt, err := time.Parse(time.RFC3339, ix.URLs[collecte.CleCollecte(u, "")])
		return err != nil || maintenant.Sub(tt) >= 24*time.Hour
	}
	collecte.Rebondir(ctx, parent, 0, collecte.Recolter, garder, func(tv collecte.Tentative) {
		l := collecte.Ligne{T: time.Now().UTC().Format(time.RFC3339), Session: t.session, URL: tv.URL, Outil: tv.Cible.Schema,
			Famille: t.famille, Agent: collecte.AgentPour("wget"), Evid: t.evid, Precedent: t.precedent, RebondDe: sha, Campagne: t.campagne}
		ix.URLs[collecte.CleCollecte(tv.URL, "")] = l.T
		collecte.EcrireAtomique(filepath.Join(*dossier, "index.json"), func(f *os.File) error { return json.NewEncoder(f).Encode(ix) })
		l.IP, l.Code = tv.Res.IP, tv.Res.Code
		switch {
		case tv.Refuse:
			l.Resultat = "refusee : " + tv.Err.Error()
		case tv.Err != nil:
			l.Resultat = "echec : " + strings.SplitN(tv.Err.Error(), "\n", 2)[0]
		case tv.Res.Contenu == nil:
			l.Resultat = "sans contenu"
		default:
			e, err := collecte.Ranger(*dossier, ix, tv.URL, tv.Res.Contenu, t.famille, maintenant)
			if err != nil {
				l.Resultat = "echec rangement : " + err.Error()
				break
			}
			collecte.Lier(e, t.evid, t.campagne)
			l.Resultat, l.Taille, l.Sha256, l.Md5, l.Type = "collectee", e.Taille, e.Sha256, e.Md5, e.Type
			l.Premiere, l.Derniere, l.Nombre = e.Premiere, e.Derniere, e.Nombre
			l.Arch = collecte.ArchDe(tv.Res.Contenu)
			rangees++
		}
		ajouterHistorique(l)
	})
	return rangees
}

// verrouiller : un seul écrivain de l'index à la fois (passage de la minuterie, import manuel).
func verrouiller() *os.File {
	f, err := os.OpenFile(filepath.Join(*dossier, ".verrou"), os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o640)
	if err != nil {
		return nil
	}
	syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
	return f
}

// importerManuel (#4574) : lit le zip (borné), le déchiffre EN MÉMOIRE, le range comme une charge collectée.
func importerManuel(source, url string, lien collecte.Lien, par string) int {
	var f *os.File
	if source == "-" {
		f = os.Stdin
	} else {
		fd, err := syscall.Open(source, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if err != nil {
			fmt.Fprintln(os.Stderr, "zip illisible :", err)
			return 1
		}
		f = os.NewFile(uintptr(fd), source)
		defer f.Close()
	}
	zipb, err := io.ReadAll(io.LimitReader(f, 2*collecte.TailleMax+1))
	if err != nil {
		fmt.Fprintln(os.Stderr, "zip illisible :", err)
		return 1
	}
	if v := verrouiller(); v != nil {
		defer v.Close()
	}
	ix := collecte.LireIndex(filepath.Join(*dossier, "index.json"))
	l, ajoutee, err := collecte.Importer(*dossier, &ix, zipb, url, lien, par, time.Now())
	if err != nil {
		audit("sas_collecte_import", map[string]any{"url": url, "importe_par": par, "resultat": "refuse : " + err.Error()})
		fmt.Fprintln(os.Stderr, "refusé :", err)
		return 1
	}
	if !ajoutee {
		fmt.Println("déjà connu pour cette URL : rien ajouté")
		return 0
	}
	if err := collecte.EcrireAtomique(filepath.Join(*dossier, "index.json"), func(f *os.File) error { return json.NewEncoder(f).Encode(ix) }); err != nil {
		fmt.Fprintln(os.Stderr, "index non écrit :", err)
		return 1
	}
	ajouterHistorique(l)
	fmt.Printf("importé : %s %s %s (%d octets) servi au banc sous %q\n", l.Sha256, l.Type, l.Arch, l.Taille, collecte.NomCatalogue(url))
	return 0
}

type tache struct {
	url, session, outil, arch string
	famille                   []string
	// #4463 : EVID du Honeypot (ou EVID-TEST de l'essai), empreinte du maillon précédent, campagne de l'hôte.
	evid, precedent, campagne string
}

func main() {
	essai := flag.String("essai", "", "collecte unique de cette URL (essai de l'administrateur, mêmes gardes)")
	reprendre := flag.String("reprendre", "", "URL d'une session RÉELLE à retenter sans attendre 24 h (même passage, mêmes gardes)")
	seulementSondes := flag.Bool("sondes", false, "sondes seulement, code de sortie 0 si toutes bloquées")
	importer := flag.String("importer", "", "import manuel d'un zip AES « infected » à une entrée (« - » = entrée standard), #4574")
	urlImport := flag.String("url", "", "avec --importer : URL d'origine (validée, jamais jointe)")
	sessionImport := flag.String("session", "", "avec --importer : session à lier")
	evidImport := flag.String("evid", "", "avec --importer : EVID à lier")
	campagneImport := flag.String("campagne", "", "avec --importer : campagne à lier")
	par := flag.String("par", "", "avec --importer : compte de l'administrateur (SUDO_USER, posé par secubox-sas-telnetctl)")
	flag.Parse()
	if *importer != "" {
		if u, err := user.Current(); err != nil || u.Username != "secubox-sas-collecte" {
			fmt.Fprintln(os.Stderr, "--importer : seulement sous l'uid du collecteur (secubox-sas-telnetctl importer), jamais en root")
			os.Exit(2)
		}
		os.Exit(importerManuel(*importer, *urlImport, collecte.Lien{Session: *sessionImport, Evid: *evidImport, Campagne: *campagneImport}, *par))
	}
	if *essai != "" || *reprendre != "" {
		if u, err := user.Current(); err != nil || u.Username != "secubox-sas-collecte" {
			fmt.Fprintln(os.Stderr, "--essai : seulement sous l'uid du collecteur (systemd-run --uid=secubox-sas-collecte -p ... ), jamais en root")
			os.Exit(2)
		}
	}
	ctx := context.Background()
	maintenant := time.Now().UTC()
	etat := Etat{T: maintenant.Format(time.RFC3339)}
	cheminEtat := filepath.Join(*dossier, "collecte.json")
	ecrireEtat := func() {
		collecte.EcrireAtomique(cheminEtat, func(f *os.File) error { return json.NewEncoder(f).Encode(etat) })
	}

	c, _, err := conf.Lire(cheminConf)
	etat.Demandee = err == nil && c.Collecte && c.Mode != conf.ModeArret
	etat.Sondes = sondes(ctx)
	if *seulementSondes {
		for _, s := range etat.Sondes {
			fmt.Printf("%-28s %v %s\n", s.Cible, s.Bloquee, s.Detail)
		}
		if !toutesBloquees(etat.Sondes) {
			os.Exit(1)
		}
		return
	}
	if !toutesBloquees(etat.Sondes) {
		etat.Raison = "sondes d'isolement du collecteur en échec : collecte coupée"
		ecrireEtat()
		audit("sas_collecte_sondes_echec", map[string]any{"sondes": etat.Sondes})
		os.Exit(1)
	}
	// Un seul interrupteur de sûreté pour les deux : sans preuve d'isolement fraîche du sas, pas de collecte non plus.
	if !preuveSas(maintenant) && *essai == "" {
		etat.Raison = "preuve d'isolement du sas absente ou périmée : collecte suspendue"
		ecrireEtat()
		audit("sas_collecte_suspendue", map[string]any{"raison": etat.Raison})
		return
	}
	if !etat.Demandee && *essai == "" {
		etat.Raison = "coupée par la configuration"
		ecrireEtat()
		return
	}
	etat.Active = true

	// Index relu SOUS verrou : un import manuel concurrent n'est pas écrasé (#4574).
	if v := verrouiller(); v != nil {
		defer v.Close()
	}
	ix := collecte.LireIndex(filepath.Join(*dossier, "index.json"))
	var taches []tache
	r, errAnalyse := lireAnalyse()
	ouvertes := map[string]bool{}
	if errAnalyse == nil {
		for _, c := range r.Campagnes {
			if t, err := time.Parse(time.RFC3339Nano, c.Derniere); err == nil && maintenant.Sub(t) < collecte.Conservation {
				ouvertes[c.ID] = true
			}
		}
	}
	if *essai != "" {
		taches = []tache{{url: *essai, session: "essai-administrateur", outil: "essai", evid: journal.NouvelEvid(maintenant, true)}}
	} else if errAnalyse == nil {
		vu := map[string]bool{}
		for _, s := range r.Sessions {
			if s.Test {
				continue // session de l'hôte ou d'essai : jamais collectée (#4453)
			}
			for _, i := range s.IoC {
				// #4475 : une collecte par URL ET par architecture du décor servi, au plus une fois par 24 h.
				cle := collecte.CleCollecte(i.Valeur, s.Decor)
				if i.Genre != "url" || vu[cle] {
					continue
				}
				vu[cle] = true
				if t, err := time.Parse(time.RFC3339, ix.URLs[cle]); err == nil && maintenant.Sub(t) < 24*time.Hour && i.Valeur != *reprendre {
					continue
				}
				taches = append(taches, tache{url: i.Valeur, session: s.ID, outil: i.Outil, arch: s.Decor, famille: s.Famille,
					evid: s.Evid, precedent: s.EvidEmpreinte, campagne: s.Campagne})
			}
		}
	}
	if len(taches) > parPassage {
		taches = taches[:parPassage]
	}
	if *reprendre != "" {
		// Seulement une URL vue dans une session réelle ; sinon rien n'est tenté.
		var seule []tache
		for _, t := range taches {
			if t.url == *reprendre {
				seule = []tache{t}
				break
			}
		}
		taches = seule
	}
	for _, t := range taches {
		l := collecte.Ligne{T: time.Now().UTC().Format(time.RFC3339), Session: t.session, URL: t.url, Outil: t.outil, Famille: t.famille,
			Agent: collecte.AgentPour(t.outil), Arch: t.arch, Evid: t.evid, Precedent: t.precedent, Campagne: t.campagne}
		ix.URLs[collecte.CleCollecte(t.url, t.arch)] = l.T
		// Noté AVANT la sortie : un arrêt brutal (mémoire, délai) ne relance pas la même URL avant 24 h.
		collecte.EcrireAtomique(filepath.Join(*dossier, "index.json"), func(f *os.File) error { return json.NewEncoder(f).Encode(ix) })
		cible, err := collecte.Analyser(t.url)
		cible.Agent = t.outil
		if err != nil {
			l.Resultat = "refusee : " + err.Error()
			etat.Refus = append(etat.Refus, l.Resultat)
			ajouterHistorique(l)
			continue
		}
		r, err := collecte.Recolter(ctx, cible)
		l.IP, l.Code = r.IP, r.Code
		switch {
		case err != nil:
			l.Resultat = "echec : " + strings.SplitN(err.Error(), "\n", 2)[0]
		case r.Contenu == nil:
			l.Resultat = "sans contenu"
		default:
			e, err := collecte.Ranger(*dossier, &ix, t.url, r.Contenu, t.famille, maintenant)
			if err != nil {
				l.Resultat = "echec rangement : " + err.Error()
				break
			}
			collecte.Lier(e, t.evid, t.campagne)
			l.Resultat, l.Taille, l.Sha256, l.Md5, l.Type = "collectee", e.Taille, e.Sha256, e.Md5, e.Type
			l.Premiere, l.Derniere, l.Nombre = e.Premiere, e.Derniere, e.Nombre
			etat.Collects++
		}
		contenu := r.Contenu
		r.Contenu = nil
		ajouterHistorique(l)
		if l.Resultat == "collectee" {
			etat.Collects += rebondir(ctx, &ix, contenu, l.Sha256, t, maintenant)
		}
		contenu = nil
	}
	for _, sha := range collecte.Purger(*dossier, &ix, collecte.Quota) {
		audit("sas_collecte_purge", map[string]any{"sha256": sha, "raison": "quota 2 Go"})
	}
	// Conservation 90 j (#4463), seulement quand l'analyse de l'hôte est lisible : sans elle, aucune campagne
	// ne peut être dite ouverte, et l'on ne purge rien.
	if errAnalyse == nil {
		for _, sha := range collecte.PurgerAnciens(*dossier, &ix, maintenant, ouvertes) {
			audit("sas_collecte_purge", map[string]any{"sha256": sha, "raison": "conservation 90 jours, aucune campagne ouverte"})
		}
	}
	collecte.EcrireAtomique(filepath.Join(*dossier, "index.json"), func(f *os.File) error { return json.NewEncoder(f).Encode(ix) })
	ecrireEtat()
}
