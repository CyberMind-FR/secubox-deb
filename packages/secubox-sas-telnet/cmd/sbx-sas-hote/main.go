// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

// sbx-sas-hote — côté hôte du sas telnet (#4396). Utilisateur secubox-sas-telnet, seule capacité CAP_NET_ADMIN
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
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/CyberMind-FR/secubox-deb/secubox-sas-telnet/internal/analyse"
	"github.com/CyberMind-FR/secubox-deb/secubox-sas-telnet/internal/conf"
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
	T                   string `json:"t"`
	Mode                string `json:"mode"`
	RedirectionDemandee bool   `json:"redirection_demandee"`
	RedirectionActive   bool   `json:"redirection_active"`
	SondeOK             bool   `json:"sonde_ok"`
	Bannis              int    `json:"bannis_recopies"`
	SortiesBloquees     int64  `json:"sorties_bloquees"`
	Erreur              string `json:"erreur,omitempty"`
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
	_ = os.Remove(f.Name())
}

// bloquees : paquets jetés par les drop du sas (tout ce que le conteneur a tenté et tout accès direct refusé).
func bloquees(ctx context.Context) int64 {
	out, err := nft(ctx, "", "-j", "list", "table", "inet", "secubox_sas_telnet")
	if err != nil {
		return -1
	}
	return nftsas.CompteurDrops(out)
}

func battement(ctx context.Context, cheminConf, cible string, port int) Etat {
	c, av, err := conf.Lire(cheminConf)
	for _, a := range av {
		log.Printf("sbx-sas-hote: configuration : %s", a)
	}
	e := Etat{T: time.Now().UTC().Format(time.RFC3339), Mode: c.Mode}
	if err != nil {
		e.Erreur = "configuration illisible : " + err.Error()
	}
	e.RedirectionDemandee = err == nil && c.Mode != conf.ModeArret && c.RedirectionWAN
	e.SondeOK = sonde(cible)
	e.SortiesBloquees = bloquees(ctx)
	couper := func(motif string) Etat {
		if motif != "" && e.Erreur == "" {
			e.Erreur = motif
		}
		if _, err := nft(ctx, nftsas.ScriptCoupe(), "-f", "-"); err != nil {
			e.Erreur += " ; " + err.Error()
		}
		return e
	}
	if !e.RedirectionDemandee {
		return couper("")
	}
	if !e.SondeOK {
		return couper("sas injoignable : redirection retirée")
	}
	b, err := bannis(ctx)
	if err != nil {
		return couper("copie des bannis impossible : " + err.Error())
	}
	e.Bannis = len(b)
	if _, err := nft(ctx, nftsas.ScriptRenouvelle(b, port, 90*time.Second), "-f", "-"); err != nil {
		return couper(err.Error())
	}
	e.RedirectionActive = true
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
		return
	}
	_, err = f.Write(append(b, '\n'))
	f.Close()
	if err == nil && os.Chmod(f.Name(), 0o640) == nil && os.Rename(f.Name(), chemin) == nil {
		return
	}
	_ = os.Remove(f.Name())
}

// analyser : rapport des captures + fins de session à transmettre à authwatch.
//
// FIN DE SESSION (relecture I5). Une ligne n'est écrite que pour une session TERMINÉE dont l'adresse a été vue
// par le NOYAU dans la redirection (ensemble vus4) : l'adresse écrite par le conteneur n'est jamais crue seule.
// La ligne ne porte que des champs de l'hôte : horodatage, adresse validée, motif fixe.
var lecteur analyse.Lecteur

func analyser(ctx context.Context, captures, dossier, fins string) {
	ss := lecteur.Dossier(captures)
	ecrireJSON(filepath.Join(dossier, "analyse.json"), analyse.Construire(ss))
	out, err := nft(ctx, "", "-j", "list", "set", "inet", "secubox_sas_telnet", "vus4")
	if err != nil {
		return
	}
	vus, err := nftsas.Elements(out)
	if err != nil || len(vus) == 0 {
		return
	}
	notees := map[string]bool{}
	cheminNotees := filepath.Join(dossier, "fins-notees.json")
	if b, err := os.ReadFile(cheminNotees); err == nil && len(b) < 1<<20 {
		var l []string
		if json.Unmarshal(b, &l) == nil {
			for _, x := range l {
				notees[x] = true
			}
		}
	}
	f, err := os.OpenFile(fins, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o640)
	if err != nil {
		return
	}
	defer f.Close()
	for _, s := range ss {
		a, err := netip.ParseAddr(s.Src)
		if err != nil || !s.Terminee || notees[s.ID] || !a.Is4() || !a.IsGlobalUnicast() || a.IsPrivate() {
			continue
		}
		vu := false
		for _, p := range vus {
			vu = vu || p.Contains(a)
		}
		if !vu {
			continue
		}
		fmt.Fprintf(f, "%s sas-telnet fin de session source=%s\n", time.Now().UTC().Format(time.RFC3339), a)
		notees[s.ID] = true
	}
	var l []string
	for k := range notees {
		l = append(l, k)
	}
	if len(l) > 5000 {
		l = l[len(l)-5000:]
	}
	ecrireJSON(cheminNotees, l)
}

func main() {
	cheminConf := flag.String("conf", "/etc/secubox/sas-telnet.toml", "configuration")
	cible := flag.String("cible", "10.231.23.2:2323", "écoute du sas")
	port := flag.Int("port", 23, "port WAN redirigé")
	etat := flag.String("etat", "/run/secubox-sas-telnet/etat.json", "fichier d'état")
	intervalle := flag.Duration("intervalle", 20*time.Second, "battement")
	unefois := flag.Bool("une-fois", false, "un seul battement")
	captures := flag.String("captures", "/var/lib/secubox-sas-telnet/capture/sessions", "captures du conteneur")
	dossier := flag.String("dossier", "/var/lib/secubox-sas-telnet/hote", "rapports de l'hôte")
	fins := flag.String("fins", "/var/log/secubox/sas-telnet/fins.log", "fins de session pour authwatch")
	verifier := flag.String("verifier", "", "vérifie un fichier de configuration et sort (0 = valide)")
	valeurs := flag.Bool("valeurs-lxc", false, "imprime les valeurs VALIDÉES pour le modèle LXC et nft, et sort")
	flag.Parse()
	if *valeurs {
		c, av, err := conf.Lire(*cheminConf)
		if err != nil || len(av) > 0 {
			fmt.Fprintln(os.Stderr, "configuration refusée :", err, av)
			os.Exit(1)
		}
		fmt.Printf("DECOR=%s\nSMAX=%d\nSPAR=%d\nDUREE=%d\nINACT=%d\nCMAX=%d\nWAN=%s\n", c.Decor, c.SessionsMax,
			c.SessionsParSource, int(c.DureeMax.Seconds()), int(c.Inactivite.Seconds()), c.CommandesMax, c.InterfaceWAN)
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
		e := battement(ctx, *cheminConf, *cible, *port)
		ecrireEtat(*etat, e)
		analyser(ctx, *captures, *dossier, *fins)
		if r := fmt.Sprintf("%v/%v/%s", e.RedirectionActive, e.SondeOK, e.Erreur); r != prec {
			log.Printf("sbx-sas-hote: mode=%s redirection demandée=%v active=%v sonde=%v bannis=%d %s",
				e.Mode, e.RedirectionDemandee, e.RedirectionActive, e.SondeOK, e.Bannis, e.Erreur)
			prec = r
		}
		if *unefois {
			return
		}
		time.Sleep(*intervalle)
	}
}
