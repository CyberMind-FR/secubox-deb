// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

// (pour nft). Ne lance jamais rien d'autre que nft ; ne bannit jamais lui-même (plan relu par root, #4643).
// (pour nft). Ne lance jamais rien d'autre que nft.
//
// BATTEMENT. Toutes les 20 s : si la redirection du WAN est demandée (mode ≠ arret ET redirection_wan = true),
// sonde le sas (10.231.23.2:2323) et recopie les bannis du WAF ; les deux réussis ⇒ l'élément `actif` est reposé
// pour 90 s. Sinon il est retiré. Le service, le conteneur ou la copie qui meurent ⇒ la redirection s'éteint seule
// dans le noyau, et le port 23 revient au leurre d'authwatch.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/CyberMind-FR/secubox-deb/secubox-sas-telnet/internal/analyse"
	"github.com/CyberMind-FR/secubox-deb/secubox-sas-telnet/internal/conf"
	"github.com/CyberMind-FR/secubox-deb/secubox-sas-telnet/internal/finban"
	"github.com/CyberMind-FR/secubox-deb/secubox-sas-telnet/internal/nftsas"
)

// Sources des bannis : la première est obligatoire (sbxwaf), les autres facultatives (module absent = vide).
var sources = []struct {
	table, set string
	requis     bool
}{
	{"inet secubox", "waf_ban", true},
	{"inet secubox_waf_blocs", "blocs4", false},
	{"inet secubox_meshban", "banned", false},
}

// Etat : publié pour l'API et secubox-sas-telnetctl.
type Etat struct {
	Ports               []int  `json:"ports,omitempty"`
	T                   string `json:"t"`
	Mode                string `json:"mode"`
	RedirectionDemandee bool   `json:"redirection_demandee"`
	RedirectionActive   bool   `json:"redirection_active"`
	SondeOK             bool   `json:"sonde_ok"`
	Bannis              int    `json:"bannis_recopies"`
	SortiesBloquees     int64  `json:"sorties_bloquees"`
	Erreur              string `json:"erreur,omitempty"`
	// #4509 : faux SSH (port 22 du WAN, sources publiques).
	SSHDemandee bool `json:"redirection_ssh_demandee"`
	SSHActive   bool `json:"redirection_ssh_active"`
	SondeSSHOK  bool `json:"sonde_ssh_ok"`
}

var nftBin = "/usr/sbin/nft"

func nft(ctx context.Context, entree string, args ...string) ([]byte, error) {
	ctx, annule := context.WithTimeout(ctx, 20*time.Second)
	defer annule()
	c := exec.CommandContext(ctx, nftBin, args...)
	if entree != "" {
		c.Stdin = strings.NewReader(entree)
	}
	var e bytes.Buffer
	c.Stderr = &e
	out, err := c.Output()
	if err != nil {
		return out, fmt.Errorf("nft %s : %v %s", strings.Join(args, " "), err, strings.TrimSpace(e.String()))
	}
	return out, nil
}

func sonde(cible string) bool {
	c, err := net.DialTimeout("tcp4", cible, 2*time.Second)
	if err != nil {
		return false
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	b := make([]byte, 32)
	n, _ := c.Read(b)
	return bytes.Contains(b[:n], []byte("login"))
}

// sondeSSH : le faux SSH répond par sa version (la connexion muette ne laisse aucune capture).
func sondeSSH(cible string) bool {
	c, err := net.DialTimeout("tcp4", cible, 2*time.Second)
	if err != nil {
		return false
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	b := make([]byte, 64)
	n, _ := io.ReadAtLeast(c, b, 8)
	return bytes.HasPrefix(b[:n], []byte("SSH-2.0-"))
}

// derniersBannis : copie du dernier relevé, pour marquer « deja_banni » (#4428).
var derniersBannis atomic.Pointer[[]netip.Prefix]

func estBanni(a netip.Addr) bool {
	l := derniersBannis.Load()
	if l == nil {
		return false
	}
	for _, p := range *l {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func bannis(ctx context.Context) ([]netip.Prefix, error) {
	var tous []netip.Prefix
	for _, s := range sources {
		out, err := nft(ctx, "", append([]string{"-j", "list", "set"}, append(strings.Fields(s.table), s.set)...)...)
		if err != nil {
			if s.requis {
				return nil, err
			}
			continue
		}
		ps, err := nftsas.Elements(out)
		if err != nil {
			return nil, fmt.Errorf("%s %s : %w", s.table, s.set, err)
		}
		tous = append(tous, ps...)
	}
	return nftsas.Fusionner(tous), nil
}

func ecrireEtat(chemin string, e Etat) {
	b, _ := json.MarshalIndent(e, "", "  ")
	f, err := os.CreateTemp(filepath.Dir(chemin), ".etat-*")
	if err != nil {
		return
	}
	_, err = f.Write(append(b, '\n'))
	f.Close()
	if err == nil && os.Chmod(f.Name(), 0o640) == nil && os.Rename(f.Name(), chemin) == nil {
		return
	}
	signalerEcriture(chemin, err)
	_ = os.Remove(f.Name())
}

// signalerEcriture : un rapport non écrit rend la vue Captures muette ; le dire une fois par chemin.
var ecrituresSignalees = map[string]bool{}

func signalerEcriture(chemin string, err error) {
	if !ecrituresSignalees[chemin] {
		ecrituresSignalees[chemin] = true
		log.Printf("sbx-sas-hote: écriture impossible de %s : %v", chemin, err)
	}
}

// bloquees : paquets jetés par les drop du sas (tout ce que le conteneur a tenté et tout accès direct refusé).
func bloquees(ctx context.Context) int64 {
	out, err := nft(ctx, "", "-j", "list", "table", "inet", "secubox_sas_telnet")
	if err != nil {
		return -1
	}
	return nftsas.CompteurDrops(out)
}

func battement(ctx context.Context, cheminConf, cible, cibleSSH string) Etat {
	c, av, err := conf.Lire(cheminConf)
	lue := err
	for _, a := range av {
		log.Printf("sbx-sas-hote: configuration : %s", a)
	}
	e := Etat{T: time.Now().UTC().Format(time.RFC3339), Mode: c.Mode}
	if err != nil {
		log.Printf("sbx-sas-hote: configuration illisible : %v", err)
		e.Erreur = "configuration illisible"
	}
	e.RedirectionDemandee = err == nil && c.Mode != conf.ModeArret && c.RedirectionWAN
	// #4509 : interrupteur SSH. Voulu, il reste posé même sas arrêté : le 22 public du WAN est alors JETÉ.
	sshVoulu := err == nil && c.SSHDemandee()
	e.SSHDemandee = sshVoulu
	e.Ports = c.Ports()
	e.SondeOK = sonde(cible)
	e.SondeSSHOK = sondeSSH(cibleSSH)
	e.SortiesBloquees = bloquees(ctx)
	couper := func(motif string) Etat {
		if motif != "" && e.Erreur == "" {
			e.Erreur = motif
		}
		script := nftsas.ScriptCoupe(sshVoulu)
		if lue != nil {
			// Configuration illisible : l'interrupteur SSH garde son état (échec fermé, jamais le vrai sshd).
			script = nftsas.ScriptCoupeGarde()
		}
		if _, err := nft(ctx, script, "-f", "-"); err != nil {
			log.Printf("sbx-sas-hote: coupure : %v", err)
			e.Erreur += " ; coupure impossible"
		}
		return e
	}
	if !e.RedirectionDemandee && !sshVoulu {
		return couper("")
	}
	if !preuveFraiche() {
		return couper("isolement non prouvé depuis moins de 2 h : redirection retirée")
	}
	telnetPret := e.RedirectionDemandee && e.SondeOK
	sshPret := sshVoulu && e.SondeSSHOK
	if !telnetPret && !sshPret {
		return couper("sas injoignable : redirection retirée")
	}
	b, err := bannis(ctx)
	if err == nil {
		derniersBannis.Store(&b)
	}
	if err != nil {
		log.Printf("sbx-sas-hote: copie des bannis : %v", err)
		return couper("copie des bannis impossible : redirection retirée")
	}
	e.Bannis = len(b)
	var ports []int
	if telnetPret {
		ports = c.Ports()
	}
	if _, err := nft(ctx, nftsas.ScriptRenouvelle(b, ports, sshPret, sshVoulu, 90*time.Second), "-f", "-"); err != nil {
		log.Printf("sbx-sas-hote: renouvellement : %v", err)
		return couper("renouvellement nft impossible : redirection retirée")
	}
	e.RedirectionActive = telnetPret
	e.SSHActive = sshPret
	if e.RedirectionDemandee && !telnetPret {
		e.Erreur = "sas telnet injoignable : redirection du 23 retirée"
	}
	if sshVoulu && !sshPret {
		e.Erreur = strings.TrimPrefix(e.Erreur+" ; faux SSH injoignable : 22 public jeté", " ; ")
	}
	return e
}

// ecrireJSON : écriture atomique 0640.
func ecrireJSON(chemin string, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		return
	}
	f, err := os.CreateTemp(filepath.Dir(chemin), ".tmp-*")
	if err != nil {
		signalerEcriture(chemin, err)
		return
	}
	_, err = f.Write(append(b, '\n'))
	f.Close()
	if err == nil && os.Chmod(f.Name(), 0o640) == nil && os.Rename(f.Name(), chemin) == nil {
		return
	}
	_ = os.Remove(f.Name())
}

// analyser : rapport des captures + ban de fin de session (#4643).
//
// FIN DE SESSION (relecture I5). Un ban n'est demandé que pour une session TERMINÉE dont l'adresse a été vue
// par le NOYAU dans la redirection (ensemble vus4) : l'adresse écrite par le conteneur n'est jamais crue seule.
// Observation : la source entre dans le plan hote/bans-fin.json ; sbx-sas-bannir-fin (root, déclenché par le
// chemin) revalide, bannit 7 j par wafctl et écrit `sas_ban`. Banzaï : aucun ban, ligne `sas_ban_omis` écrite ici.
var lecteur analyse.Lecteur

func lireSansLien(chemin string) ([]byte, error) {
	f, err := os.OpenFile(chemin, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, 1<<20))
}

// CheminPreuve : écrit par root (secubox-sas-telnetctl preuve-isolement), dossier root 0755.
const CheminPreuve = "/var/lib/secubox-sas-telnet/preuve.json"

// preuveFraiche : la redirection n'est permise que si l'isolement a été PROUVÉ il y a moins de 2 h (décision du
// propriétaire du 06/12 : actif par défaut, mais seulement après des sondes réussies ; la sonde horaire coupe).
func preuveFraiche() bool {
	b, err := lireSansLien(CheminPreuve)
	if err != nil {
		return false
	}
	var p struct {
		T      string `json:"t"`
		Prouve bool   `json:"prouve"`
		Fuites int    `json:"fuites"`
		Essais int    `json:"essais"`
	}
	if json.Unmarshal(b, &p) != nil || !p.Prouve || p.Fuites != 0 || p.Essais < 6 {
		return false
	}
	t, err := time.Parse(time.RFC3339, p.T)
	return err == nil && time.Since(t) < 2*time.Hour && time.Since(t) > -5*time.Minute
}

// Resume : compteurs compacts pour /status (l'API ne relit pas le rapport complet à chaque appel).
type Resume struct {
	T           string         `json:"t"`
	Sessions24h int            `json:"sessions_24h"`
	Acceptees   int            `json:"connexions_acceptees_24h"`
	Campagnes   int            `json:"campagnes"`
	Signatures  int            `json:"signatures"`
	Familles    map[string]int `json:"familles_24h"`
	Indicateurs int            `json:"indicateurs_proposes"`
}

func analyser(ctx context.Context, captures, dossier, audit string) {
	// Banzaï : pas de ban de fin de session, le même robot doit pouvoir revenir (décision du 06/12) ; audité (#4643).
	cc, _, _ := conf.Lire("/etc/secubox/sas-telnet.toml")
	banzai := cc.Mode == conf.ModeBanzai
	ss := lecteur.Dossier(captures)
	var vus []netip.Prefix
	if out, err := nft(ctx, "", "-j", "list", "set", "inet", "secubox_sas_telnet", "vus4"); err == nil {
		vus, _ = nftsas.Elements(out)
	}
	confirme := func(src string) bool {
		a, err := netip.ParseAddr(src)
		if err != nil {
			return false
		}
		for _, p := range vus {
			if p.Contains(a) {
				return true
			}
		}
		return false
	}
	r := analyse.Construire(ss, confirme)
	for i := range r.Sessions {
		if a, err := netip.ParseAddr(r.Sessions[i].Src); err == nil && estBanni(a) {
			r.Sessions[i].DejaBanni = true
		}
	}
	ecrireJSON(filepath.Join(dossier, "analyse.json"), r)
	res := Resume{T: time.Now().UTC().Format(time.RFC3339), Campagnes: len(r.Campagnes), Signatures: len(r.Signatures), Familles: map[string]int{}}
	seuil := time.Now().UTC().Add(-24 * time.Hour).Format(time.RFC3339)
	for _, s := range r.Sessions {
		if s.Debut < seuil {
			continue
		}
		res.Sessions24h++
		if s.Accepte {
			res.Acceptees++
		}
		for _, f := range s.Famille {
			nom := strings.TrimPrefix(strings.SplitN(f, " (", 2)[0], "ressemble à ")
			res.Familles[nom]++
		}
	}
	for _, i := range r.Indicateurs {
		if i.Etat == "propose" {
			res.Indicateurs++
		}
	}
	ecrireJSON(filepath.Join(dossier, "resume.json"), res)
	if len(vus) == 0 {
		return
	}
	notees := map[string]bool{}
	cheminNotees := filepath.Join(dossier, "fins-notees.json")
	if b, err := lireSansLien(cheminNotees); err == nil && len(b) < 1<<20 {
		var l []string
		if json.Unmarshal(b, &l) == nil {
			for _, x := range l {
				notees[x] = true
			}
		}
	}
	// Plan des bans demandés (#4643), lu par sbx-sas-bannir-fin (root) qui revalide et pose le ban.
	cheminPlan := filepath.Join(dossier, finban.NomPlan)
	var plan []finban.Entree
	if b, err := lireSansLien(cheminPlan); err == nil {
		_ = json.Unmarshal(b, &plan)
	}
	lus := len(plan)
	plan = finban.Elaguer(plan, time.Now())
	// Écrit seulement s'il change : chaque écriture déclenche l'unité root (PathChanged).
	change := len(plan) != lus
	for _, s := range ss {
		a, err := netip.ParseAddr(s.Src)
		if err != nil || !s.Terminee || notees[s.ID] || !finban.SessionValide(s.ID) {
			continue
		}
		vu := false
		for _, p := range vus {
			vu = vu || p.Contains(a)
		}
		if !vu || !finban.Bannissable(a) {
			continue // jamais le LAN, le maillage, le loopback (#4643) ; adresse non vue par le noyau : jamais crue
		}
		if estBanni(a) {
			notees[s.ID] = true // déjà banni ailleurs : pas de nouveau ban ni de ligne (#4428)
			continue
		}
		if banzai {
			// Notée sans ban : un retour en observation ne la bannit pas après coup. L'absence de ban est auditée.
			if auditer(audit, finban.Ligne(time.Now(), "sas_ban_omis", a.String(), []string{s.ID}, "omis", "banzai")) {
				notees[s.ID] = true
			}
			continue
		}
		var ok bool
		if plan, ok = finban.Ajouter(plan, a, s.ID, time.Now()); ok {
			change = true
		}
		notees[s.ID] = true
	}
	if change {
		ecrireJSON(cheminPlan, plan)
	}
	// Ne garder que les sessions encore présentes : la liste reste bornée par le dossier lui-même.
	var l []string
	for _, s := range ss {
		if notees[s.ID] {
			l = append(l, s.ID)
		}
	}
	ecrireJSON(cheminNotees, l)
}

// auditer : une ligne dans audit.log (ACL d'écriture du compte, fichier jamais créé ni suivi s'il est un lien).
func auditer(chemin string, ligne []byte) bool {
	f, err := os.OpenFile(chemin, os.O_WRONLY|os.O_APPEND|syscall.O_NOFOLLOW, 0)
	if err != nil {
		signalerEcriture(chemin, err)
		return false
	}
	defer f.Close()
	if _, err := f.Write(ligne); err != nil {
		signalerEcriture(chemin, err)
		return false
	}
	return true
}

func main() {
	cheminConf := flag.String("conf", "/etc/secubox/sas-telnet.toml", "configuration")
	cible := flag.String("cible", "10.231.23.2:2323", "écoute du sas")
	cibleSSH := flag.String("cible-ssh", "10.231.23.2:2222", "écoute du faux SSH du sas (#4509)")
	etat := flag.String("etat", "/run/secubox-sas-telnet/etat.json", "fichier d'état")
	intervalle := flag.Duration("intervalle", 20*time.Second, "battement")
	unefois := flag.Bool("une-fois", false, "un seul battement")
	captures := flag.String("captures", "/var/lib/secubox-sas-telnet/capture/sessions", "captures du conteneur")
	dossier := flag.String("dossier", "/var/lib/secubox-sas-telnet/hote", "rapports de l'hôte")
	audit := flag.String("audit", "/var/log/secubox/audit.log", "journal d'audit (sas_ban_omis en banzaï, #4643)")
	verifier := flag.String("verifier", "", "vérifie un fichier de configuration et sort (0 = valide)")
	valeurs := flag.Bool("valeurs-lxc", false, "imprime les valeurs VALIDÉES pour le modèle LXC et nft, et sort")
	flag.Parse()
	if *valeurs {
		c, av, err := conf.Lire(*cheminConf)
		if err != nil || len(av) > 0 {
			fmt.Fprintln(os.Stderr, "configuration refusée :", err, av)
			os.Exit(1)
		}
		wan := c.InterfaceWAN
		if wan == conf.InterfaceAuto {
			table, err := os.ReadFile("/proc/net/route")
			if err == nil {
				wan, err = conf.InterfaceParDefaut(string(table))
			}
			if err != nil {
				fmt.Fprintln(os.Stderr, "interface WAN :", err)
				os.Exit(1)
			}
		}
		fmt.Printf("BANZAI=%v\n", c.Mode == conf.ModeBanzai)
		fmt.Printf("SSH=%v\n", c.SSHDemandee())
		// Noms de la bibliothèque seulement (validés par conf) : sûrs pour sed et la ligne de commande LXC.
		fmt.Printf("EXCLUS=%s\n", strings.Join(c.DecorsExclus, ","))
		fmt.Printf("DECOR=%s\nSMAX=%d\nSPAR=%d\nDUREE=%d\nINACT=%d\nCMAX=%d\nWAN=%s\n", c.Decor, c.SessionsMax,
			c.SessionsParSource, int(c.DureeMax.Seconds()), int(c.Inactivite.Seconds()), c.CommandesMax, wan)
		return
	}
	if *verifier != "" {
		_, av, err := conf.Lire(*verifier)
		for _, a := range av {
			fmt.Println(a)
		}
		if err != nil || len(av) > 0 {
			os.Exit(1)
		}
		return
	}
	ctx := context.Background()
	prec := ""
	for {
		e := battement(ctx, *cheminConf, *cible, *cibleSSH)
		ecrireEtat(*etat, e)
		analyser(ctx, *captures, *dossier, *audit)
		if r := fmt.Sprintf("%v/%v/%v/%v/%s", e.RedirectionActive, e.SondeOK, e.SSHActive, e.SondeSSHOK, e.Erreur); r != prec {
			log.Printf("sbx-sas-hote: mode=%s redirection demandée=%v active=%v sonde=%v ssh demandé=%v actif=%v sonde=%v bannis=%d %s",
				e.Mode, e.RedirectionDemandee, e.RedirectionActive, e.SondeOK, e.SSHDemandee, e.SSHActive, e.SondeSSHOK, e.Bannis, e.Erreur)
			prec = r
		}
		if *unefois {
			return
		}
		time.Sleep(*intervalle)
	}
}
