// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

// Package honeyevent : contrat d'événement commun HoneyEvent v1 à tous les leurres (#4570, épopée HoneyGate #4569).
//
// Spécification : docs/sas/HONEYEVENT.md ; schéma : packages/secubox-sas-analyse/schema/honeyevent-1.schema.json.
// Jumeau Python : packages/secubox-sas-analyse/sas_analyse/honeyevent.py. Les deux rendent les MÊMES octets et les
// mêmes empreintes, vérifiés par les vecteurs partagés packages/secubox-sas-analyse/tests/honeyevent/.
//
// Paquet hors de internal/ pour que les futurs simulateurs (HG-02, autres modules Go) puissent l'importer. Ce lot ne
// change RIEN à ce qu'écrivent les capteurs : validation, empreinte, et adaptateurs de lecture seulement.
//
// Un événement est un map[string]any tel que le rend Lire (nombres en json.Number) ou tel que le bâtissent les
// adaptateurs (entiers en int). Intégrité : empreinte = sha256 du JSON canonique (clés triées, compact, HTML non
// échappé) sans le champ « empreinte » ; precedent = empreinte du précédent de la session (chaîne EVID #4463).
package honeyevent

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Version du contrat.
const Version = 1

// TailleMax : octets du JSON canonique d'un événement. IoCMax : indicateurs par commande.
const (
	TailleMax = 16384
	IoCMax    = 32
)

// Types : vocabulaire fermé.
var Types = []string{"connexion", "authentification", "commande", "telechargement_annonce", "charge_recue", "fin",
	"refus", "preuve_isolement", "troncature", "banc_rapport"}

// Bornes du rapport de banc (#4574) : éléments par liste, octets des chemins, destinations et URL assainies.
const (
	BancListeMax = 256
	BancChaine   = 512
	BancDureeMax = 120
)

var (
	bancIssues   = []string{"fin", "echeance", "erreur"}
	bancVerdicts = []string{"relaye", "puits", "refuse"}
	bancProtos   = []string{"tcp", "udp", "dns", "http", "https", "ftp", "tftp"}
	bancArchs    = []string{"arm", "aarch64", "mips", "mipsel", "i386", "x86_64", "sh"}
)

type genre int

const (
	gChaine genre = iota
	gBooleen
	gEntier
	gIoC
	gBanc
)

type regle struct {
	g     genre
	borne int
}

// donnees : clés permises par type (vocabulaire fermé en v1) ; bornes en OCTETS UTF-8.
var donnees = map[string]map[string]regle{
	"connexion": {"decor": {gChaine, 64}, "client": {gChaine, 256}, "agent": {gChaine, 32}, "sonde": {gBooleen, 0},
		"octets": {gEntier, 0}, "action": {gChaine, 32}, "detail": {gChaine, 512}},
	"authentification": {"utilisateur": {gChaine, 128}, "mot_de_passe": {gChaine, 128}, "accepte": {gBooleen, 0},
		"methode": {gChaine, 32}, "cle": {gChaine, 128}, "client": {gChaine, 256}},
	"commande":               {"commande": {gChaine, 4096}, "reponse": {gChaine, 2048}, "ioc": {gIoC, 0}},
	"telechargement_annonce": {"url": {gChaine, 512}, "outil": {gChaine, 32}, "port": {gEntier, 0}},
	"charge_recue":           {"sha256": {gChaine, 64}, "taille": {gEntier, 0}, "arch": {gChaine, 32}, "url": {gChaine, 512}},
	"fin":                    {"motif": {gChaine, 128}},
	"refus":                  {"quoi": {gChaine, 64}, "detail": {gChaine, 512}},
	"preuve_isolement":       {"prouve": {gBooleen, 0}, "essais": {gEntier, 0}, "fuites": {gEntier, 0}, "motif": {gChaine, 128}},
	"troncature":             {},
	"banc_rapport": {"arch": {gBanc, 0}, "duree_s": {gBanc, 0}, "issue": {gBanc, 0}, "appels": {gBanc, 0},
		"fichiers": {gBanc, 0}, "flux": {gBanc, 0}, "charges": {gBanc, 0}},
}

var requis = map[string][]string{"commande": {"commande"}, "telechargement_annonce": {"url"},
	"charge_recue": {"sha256"}, "refus": {"quoi"}, "preuve_isolement": {"prouve", "essais", "fuites"},
	"banc_rapport": {"arch", "duree_s", "issue", "appels", "fichiers", "flux", "charges"}}

var sourceRequise = map[string]bool{"connexion": true, "authentification": true}

var (
	reID      = regexp.MustCompile(`^[0-9a-f]{24}$`)
	reT       = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$`)
	reTDecale = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?[+-][0-9]{2}:[0-9]{2}$`)
	reNom     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	reProto   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,15}$`)
	reSite    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	reSession = reSite
	reEvid    = regexp.MustCompile(`^EVID-(TEST-)?[0-9]{8}-[0-9a-f]{12}$`)
	reSHA     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	reFormat  = regexp.MustCompile(`^[a-z0-9-]{1,32}/[0-9]{1,3}$`)
	reEntier  = regexp.MustCompile(`^-?[0-9]{1,16}$`)
	cles      = map[string]bool{"version": true, "id": true, "t": true, "capteur": true, "source": true, "session": true,
		"type": true, "donnees": true, "evid": true, "origine": true, "precedent": true, "empreinte": true}
)

// ------------------------------------------------------------------ forme canonique, empreinte, assainissement

// Canonique : JSON compact, clés triées (encoding/json trie les map), HTML non échappé — mêmes octets que
// json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=False) pour un événement conforme.
func Canonique(ev map[string]any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(ev); err != nil {
		return nil, err
	}
	return bytes.TrimRight(b.Bytes(), "\n"), nil
}

// Empreinte : sha256 hex du canonique sans le champ « empreinte ».
func Empreinte(ev map[string]any) string {
	c := make(map[string]any, len(ev))
	for k, v := range ev {
		if k != "empreinte" {
			c[k] = v
		}
	}
	b, err := Canonique(c)
	if err != nil {
		return ""
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Assainir : même échappement que journal.Assainir (contrôles hors \n \t, DEL, C1, U+2028/2029 → \xNN ; UTF-8
// invalide → U+FFFD), borné en OCTETS : au-delà, coupé à max-3 octets et suffixé « … ».
func Assainir(s string, max int) string {
	var b strings.Builder
	for _, r := range s { // range remplace l'UTF-8 invalide par U+FFFD
		switch {
		case r < 0x20 && r != '\n' && r != '\t' || r >= 0x7f && r < 0xa0 || r == 0x2028 || r == 0x2029:
			fmt.Fprintf(&b, "\\x%02x", r)
		default:
			b.WriteRune(r)
		}
	}
	r := b.String()
	if len(r) <= max {
		return r
	}
	n := 0
	for i, c := range r {
		if i+utf8.RuneLen(c) > max-3 {
			break
		}
		n = i + utf8.RuneLen(c)
	}
	return r[:n] + "…"
}

// ------------------------------------------------------------------ lecture et validation

// Lire décode UNE ligne en événement (nombres gardés en json.Number) ; refuse ce qui suit l'objet.
func Lire(ligne []byte) (map[string]any, error) {
	d := json.NewDecoder(bytes.NewReader(ligne))
	d.UseNumber()
	var ev map[string]any
	if err := d.Decode(&ev); err != nil {
		return nil, err
	}
	if d.More() {
		return nil, errors.New("données après l'objet")
	}
	return ev, nil
}

func entier(v any, bas, haut int64) (int64, bool) {
	var n int64
	switch x := v.(type) {
	case int:
		n = int64(x)
	case int64:
		n = x
	case json.Number:
		if !reEntier.MatchString(string(x)) {
			return 0, false
		}
		var err error
		if n, err = strconv.ParseInt(string(x), 10, 64); err != nil {
			return 0, false
		}
	default:
		return 0, false
	}
	return n, n >= bas && n <= haut
}

func chaineInvalide(v any, max int) string {
	s, ok := v.(string)
	if !ok {
		return "chaîne attendue"
	}
	if len(s) > max {
		return fmt.Sprintf("plus de %d octets", max)
	}
	if !utf8.ValidString(s) {
		return "caractère interdit (contrôle, U+2028/2029 ou UTF-8 invalide)"
	}
	for _, r := range s {
		if r < 0x20 && r != '\n' && r != '\t' || r >= 0x7f && r < 0xa0 || r == 0x2028 || r == 0x2029 {
			return "caractère interdit (contrôle, U+2028/2029 ou UTF-8 invalide)"
		}
	}
	return ""
}

func correspond(v any, re *regexp.Regexp) bool {
	s, ok := v.(string)
	return ok && re.MatchString(s)
}

func ipValide(v any) bool {
	s, ok := v.(string)
	if !ok || len(s) > 45 || strings.Contains(s, "%") {
		return false
	}
	if s == "local" {
		return true
	}
	_, err := netip.ParseAddr(s)
	return err == nil
}

func objet(v any, permises ...string) (map[string]any, bool) {
	m, ok := v.(map[string]any)
	if !ok {
		return nil, false
	}
	for k := range m {
		trouve := false
		for _, p := range permises {
			trouve = trouve || k == p
		}
		if !trouve {
			return nil, false
		}
	}
	return m, true
}

// Valider rend les écarts au contrat (vide = conforme). Messages équivalents à ceux du jumeau Python.
func Valider(ev map[string]any) []string {
	var e []string
	if ev == nil {
		return []string{"objet attendu"}
	}
	for k := range ev {
		if !cles[k] {
			e = append(e, "clé inconnue : "+Assainir(k, 32))
		}
	}
	if n, ok := entier(ev["version"], Version, Version); !ok || n != Version {
		e = append(e, "version : 1 attendu")
	}
	if !correspond(ev["id"], reID) {
		e = append(e, "id : 24 hex attendus")
	}
	if !correspond(ev["t"], reT) {
		e = append(e, "t : horodatage UTC RFC 3339 en Z attendu")
	}
	if c, ok := objet(ev["capteur"], "nom", "protocole", "port", "site"); !ok {
		e = append(e, "capteur : objet {nom, protocole, port, site} attendu")
	} else {
		if !correspond(c["nom"], reNom) {
			e = append(e, "capteur.nom invalide")
		}
		if !correspond(c["protocole"], reProto) {
			e = append(e, "capteur.protocole invalide")
		}
		if _, ok := entier(c["port"], 0, 65535); !ok {
			e = append(e, "capteur.port invalide")
		}
		if !correspond(c["site"], reSite) {
			e = append(e, "capteur.site invalide")
		}
	}
	typ, _ := ev["type"].(string)
	if _, ok := donnees[typ]; !ok {
		e = append(e, "type hors vocabulaire")
	}
	if s, present := ev["source"]; !present || s == nil {
		if sourceRequise[typ] {
			e = append(e, "source requise pour ce type")
		}
	} else if m, ok := objet(s, "ip", "port"); !ok {
		e = append(e, "source : objet {ip, port} attendu")
	} else {
		if !ipValide(m["ip"]) {
			e = append(e, "source.ip invalide")
		}
		if p, present := m["port"]; present {
			if _, ok := entier(p, 0, 65535); !ok {
				e = append(e, "source.port invalide")
			}
		}
	}
	if !correspond(ev["session"], reSession) {
		e = append(e, "session invalide")
	}
	if d, ok := ev["donnees"].(map[string]any); !ok {
		e = append(e, "donnees : objet attendu")
	} else if regles, ok := donnees[typ]; ok {
		e = append(e, validerDonnees(typ, d, regles)...)
	}
	if v, present := ev["evid"]; present && !correspond(v, reEvid) {
		e = append(e, "evid invalide")
	}
	if o, present := ev["origine"]; present && o != nil {
		m, ok := objet(o, "format", "empreinte")
		if !ok || !correspond(m["format"], reFormat) || !correspond(m["empreinte"], reSHA) {
			e = append(e, "origine invalide")
		}
	}
	if v, present := ev["precedent"]; present && !correspond(v, reSHA) {
		e = append(e, "precedent invalide")
	}
	if v, present := ev["empreinte"]; present {
		if !correspond(v, reSHA) {
			e = append(e, "empreinte invalide")
		} else if len(e) == 0 && v.(string) != Empreinte(ev) {
			e = append(e, "empreinte ne correspond pas au contenu")
		}
	}
	if len(e) == 0 {
		if b, err := Canonique(ev); err != nil {
			e = append(e, "non sérialisable")
		} else if len(b) > TailleMax {
			e = append(e, fmt.Sprintf("événement de plus de %d octets", TailleMax))
		}
	}
	return e
}

func validerDonnees(typ string, d map[string]any, regles map[string]regle) []string {
	var e []string
	for k, v := range d {
		r, ok := regles[k]
		if !ok {
			e = append(e, fmt.Sprintf("donnees.%s : clé hors vocabulaire du type %s", Assainir(k, 32), typ))
			continue
		}
		switch r.g {
		case gChaine:
			if err := chaineInvalide(v, r.borne); err != "" {
				e = append(e, "donnees."+k+" : "+err)
			}
		case gBooleen:
			if _, ok := v.(bool); !ok {
				e = append(e, "donnees."+k+" : booléen attendu")
			}
		case gEntier:
			if _, ok := entier(v, 0, 1<<53); !ok {
				e = append(e, "donnees."+k+" : entier positif attendu")
			}
		case gIoC:
			e = append(e, validerIoC(v)...)
		case gBanc:
			e = append(e, validerBanc(k, v)...)
		}
	}
	for _, k := range requis[typ] {
		if _, ok := d[k]; !ok {
			e = append(e, "donnees."+k+" requis")
		}
	}
	if s, ok := d["sha256"].(string); ok && typ == "charge_recue" && !reSHA.MatchString(s) {
		e = append(e, "donnees.sha256 : 64 hex attendus")
	}
	if p, ok := d["port"]; ok && typ == "telechargement_annonce" {
		if _, ok := entier(p, 0, 65535); !ok {
			e = append(e, "donnees.port invalide")
		}
	}
	return e
}

func validerIoC(v any) []string {
	l, ok := v.([]any)
	if !ok {
		if lm, ok2 := v.([]map[string]any); ok2 {
			l = make([]any, len(lm))
			for i := range lm {
				l[i] = lm[i]
			}
			ok = true
		}
	}
	if !ok || len(l) > IoCMax {
		return []string{fmt.Sprintf("donnees.ioc : liste d'au plus %d attendue", IoCMax)}
	}
	var e []string
	for _, x := range l {
		m, ok := objet(x, "genre", "valeur", "outil", "port")
		g, _ := m["genre"].(string)
		if !ok || (g != "url" && g != "hote" && g != "fichier") {
			e = append(e, "donnees.ioc : entrée invalide")
			continue
		}
		if v, ok := m["valeur"]; ok && chaineInvalide(v, 512) != "" {
			e = append(e, "donnees.ioc.valeur invalide")
		}
		if v, ok := m["outil"]; ok && chaineInvalide(v, 32) != "" {
			e = append(e, "donnees.ioc.outil invalide")
		}
		if _, ok := m["valeur"]; !ok {
			e = append(e, "donnees.ioc.valeur requise")
		}
		if p, ok := m["port"]; ok {
			if _, ok := entier(p, 0, 65535); !ok {
				e = append(e, "donnees.ioc.port invalide")
			}
		}
	}
	return e
}

// VerifierChaine contrôle empreintes et maillons « precedent » par session, dans l'ordre donné ; un maillon rompu
// est signalé, jamais réparé.
func VerifierChaine(evs []map[string]any) []string {
	var e []string
	dernier := map[any]any{}
	for n, ev := range evs {
		s := ev["session"]
		if ev["empreinte"] != Empreinte(ev) {
			e = append(e, fmt.Sprintf("#%d : empreinte incorrecte", n))
		}
		if ev["precedent"] != dernier[s] {
			e = append(e, fmt.Sprintf("#%d : precedent rompu", n))
		}
		dernier[s] = ev["empreinte"]
	}
	return e
}

// ------------------------------------------------------------------ construction

// NouvelID : 24 hex aléatoires (émission native, HG-02).
func NouvelID() string {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return ""
	}
	return hex.EncodeToString(b)
}

// Sceller pose « precedent » et « empreinte » dans l'ordre, par session.
func Sceller(evs []map[string]any) []map[string]any {
	dernier := map[string]string{}
	for _, ev := range evs {
		delete(ev, "empreinte")
		delete(ev, "precedent")
		s, _ := ev["session"].(string)
		if p := dernier[s]; p != "" {
			ev["precedent"] = p
		}
		ev["empreinte"] = Empreinte(ev)
		dernier[s] = ev["empreinte"].(string)
	}
	return evs
}

func idAdapte(format string, brut []byte, rang int) string {
	h := sha256.New()
	h.Write([]byte(format + "\n"))
	h.Write(brut)
	h.Write([]byte("\n" + strconv.Itoa(rang)))
	return hex.EncodeToString(h.Sum(nil))[:24]
}

func site(s string) string {
	if reSite.MatchString(s) {
		return s
	}
	return "inconnu"
}

// ip : gardée TELLE QUELLE si elle se lit (aucune normalisation, comme en Python) ; zone refusée.
func ip(v any) string {
	if ipValide(v) {
		return v.(string)
	}
	return ""
}

func port(v any) int {
	if n, ok := entier(v, 1, 65535); ok {
		return int(n)
	}
	return 0
}

// tUTC : RFC 3339 → UTC en Z ; une valeur déjà en Z conforme est gardée telle quelle.
func tUTC(v any) string {
	s, ok := v.(string)
	if !ok {
		return ""
	}
	if reT.MatchString(s) {
		return s
	}
	if !reTDecale.MatchString(s) {
		return ""
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return ""
	}
	return t.UTC().Format("2006-01-02T15:04:05Z")
}

func charger(brut []byte) map[string]any {
	ev, err := Lire(brut)
	if err != nil {
		return nil
	}
	return ev
}

func empreinteBrute(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func copie(m map[string]any) map[string]any {
	c := make(map[string]any, len(m))
	for k, v := range m {
		c[k] = v
	}
	return c
}

// ------------------------------------------------------------------ adaptateur : ancien JSONL du sas (telnet/SSH)

// Formats d'origine relus par les adaptateurs.
const (
	FormatSas       = "sas-jsonl/0"
	FormatAuthwatch = "authwatch-menace/0"
	FormatPreuve    = "sas-preuve/0"
)

var portPublic = map[string]int{"telnet": 23, "ssh": 22}

var typeSas = map[string]string{"debut": "connexion", "login": "authentification", "commande": "commande",
	"fin": "fin", "refus": "refus", "tronque": "troncature"}

type ligneLue struct {
	brut []byte
	d    map[string]any
}

// DepuisSasJSONL : un fichier de session du sas (journal.Evenement, une ligne par événement) → HoneyEvent v1
// scellés. Ligne illisible ou de type inconnu ignorée ; protocole et source, posés sur « debut », reportés.
func DepuisSasJSONL(lignes [][]byte, nomSite string) []map[string]any {
	var lues []ligneLue
	for _, b := range lignes {
		b = bytes.TrimRight(b, "\r\n")
		if d := charger(b); d != nil {
			lues = append(lues, ligneLue{b, d})
		}
	}
	proto := "telnet"
	var src map[string]any
	for _, l := range lues {
		if l.d["type"] == "debut" {
			if l.d["protocole"] == "ssh" {
				proto = "ssh"
			}
			if a := ip(l.d["src"]); a != "" {
				src = map[string]any{"ip": a}
				if p := port(l.d["src_port"]); p != 0 {
					src["port"] = p
				}
			}
			break
		}
	}
	capteur := map[string]any{"nom": "sas-" + proto, "protocole": proto, "port": portPublic[proto], "site": site(nomSite)}
	var out []map[string]any
	for rang, l := range lues {
		ty, _ := l.d["type"].(string)
		typ := typeSas[ty]
		t := tUTC(l.d["t"])
		sess, _ := l.d["session"].(string)
		if typ == "" || t == "" || !reSession.MatchString(sess) {
			continue
		}
		if sourceRequise[typ] && src == nil {
			continue
		}
		ev := map[string]any{"version": Version, "id": idAdapte(FormatSas, l.brut, rang), "t": t,
			"capteur": copie(capteur), "session": sess, "type": typ, "donnees": donneesSas(typ, l.d),
			"origine": map[string]any{"format": FormatSas, "empreinte": empreinteBrute(l.brut)}}
		if src != nil {
			ev["source"] = copie(src)
		}
		if correspond(l.d["evid"], reEvid) {
			ev["evid"] = l.d["evid"]
		}
		ajuster(ev)
		out = append(out, ev)
	}
	return Sceller(out)
}

// margeSceau : place gardée pour « precedent » et « empreinte » (2 × 64 hex + clés).
const margeSceau = 256

// ajuster tient l'événement sous TailleMax en retirant les derniers indicateurs tant qu'il déborde.
func ajuster(ev map[string]any) {
	d := ev["donnees"].(map[string]any)
	ioc, _ := d["ioc"].([]any)
	if ioc == nil {
		return
	}
	for len(ioc) > 0 {
		b, err := Canonique(ev)
		if err != nil || len(b) <= TailleMax-margeSceau {
			break
		}
		ioc = ioc[:len(ioc)-1]
		d["ioc"] = ioc
	}
	if len(ioc) == 0 {
		delete(d, "ioc")
	}
}

func donneesSas(typ string, d map[string]any) map[string]any {
	r := map[string]any{}
	s := func(cle string, borne int, dest string) {
		if v, ok := d[cle].(string); ok && v != "" {
			if dest == "" {
				dest = cle
			}
			r[dest] = Assainir(v, borne)
		}
	}
	str := func(cle string) string { v, _ := d[cle].(string); return v }
	switch typ {
	case "connexion":
		s("decor", 64, "")
		if d["sonde"] == true {
			r["sonde"] = true
		}
	case "authentification":
		s("utilisateur", 128, "")
		s("mot_de_passe", 128, "")
		r["accepte"] = d["accepte"] == true
		s("methode", 32, "")
		s("cle", 128, "")
		s("client", 256, "")
	case "commande":
		r["commande"] = Assainir(str("commande"), 4096)
		s("reponse", 2048, "")
		l, _ := d["ioc"].([]any)
		if len(l) > IoCMax {
			l = l[:IoCMax]
		}
		var ioc []any
		for _, x := range l {
			m, ok := x.(map[string]any)
			if !ok {
				continue
			}
			g, _ := m["genre"].(string)
			v, okv := m["valeur"].(string)
			if !okv || (g != "url" && g != "hote" && g != "fichier") {
				continue
			}
			i := map[string]any{"genre": g, "valeur": Assainir(v, 512)}
			if o, ok := m["outil"].(string); ok && o != "" {
				i["outil"] = Assainir(o, 32)
			}
			if p := port(m["port"]); p != 0 {
				i["port"] = p
			}
			ioc = append(ioc, i)
		}
		if len(ioc) > 0 {
			r["ioc"] = ioc
		}
	case "fin":
		s("motif", 128, "")
	case "refus":
		r["quoi"] = Assainir(str("motif"), 64)
		s("commande", 512, "detail")
	}
	return r
}

// ------------------------------------------------------------------ adaptateur : sbx-authwatch (journal de menaces)

var rePortDetail = regexp.MustCompile(`\(port ([0-9]{1,5})\)`)

// DepuisAuthwatch : une ligne du journal de menaces écrite par sbx-authwatch pour un leurre (tool=authwatch,
// category=leurre:<service>) → connexion + une authentification par essai, scellés. Toute autre ligne : nil.
func DepuisAuthwatch(brut []byte, nomSite string) []map[string]any {
	brut = bytes.TrimRight(brut, "\r\n")
	d := charger(brut)
	if d == nil || d["tool"] != "authwatch" {
		return nil
	}
	cat, _ := d["category"].(string)
	if !strings.HasPrefix(cat, "leurre:") {
		return nil
	}
	proto := strings.ToLower(cat[len("leurre:"):])
	t, a := tUTC(d["timestamp"]), ip(d["client_ip"])
	if !reProto.MatchString(proto) || t == "" || a == "" {
		return nil
	}
	p := 0
	rid, _ := d["rule_id"].(string)
	if m := rePortDetail.FindStringSubmatch(rid); m != nil {
		if n, err := strconv.Atoi(m[1]); err == nil && n <= 65535 {
			p = n
		}
	}
	em := empreinteBrute(brut)
	base := func(rang int, typ string, don map[string]any) map[string]any {
		return map[string]any{"version": Version, "id": idAdapte(FormatAuthwatch, brut, rang), "t": t,
			"capteur": map[string]any{"nom": "authwatch", "protocole": proto, "port": p, "site": site(nomSite)},
			"source":  map[string]any{"ip": a}, "session": "aw-" + em[:12], "type": typ, "donnees": don,
			"origine": map[string]any{"format": FormatAuthwatch, "empreinte": em}}
	}
	con := map[string]any{}
	for _, c := range []struct {
		cle   string
		borne int
	}{{"agent", 32}, {"action", 32}} {
		if v, ok := d[c.cle].(string); ok && v != "" {
			con[c.cle] = Assainir(v, c.borne)
		}
	}
	if v, ok := d["user_agent"].(string); ok && v != "" {
		con["client"] = Assainir(v, 256)
	}
	out := []map[string]any{base(0, "connexion", con)}
	essais, _ := d["essais"].([]any)
	if len(essais) > IoCMax {
		essais = essais[:IoCMax]
	}
	for i, x := range essais {
		m, ok := x.(map[string]any)
		if !ok {
			continue
		}
		don := map[string]any{"accepte": false}
		if v, ok := m["compte"].(string); ok && v != "" {
			don["utilisateur"] = Assainir(v, 128)
		}
		if v, ok := m["mot_de_passe"].(string); ok && v != "" {
			don["mot_de_passe"] = Assainir(v, 128)
		}
		out = append(out, base(i+1, "authentification", don))
	}
	return Sceller(out)
}

// ------------------------------------------------------------------ adaptateur : preuve d'isolement du sas

// DepuisPreuve : /var/lib/secubox-sas-telnet/preuve.json {t, essais, fuites, prouve, motif?} → preuve_isolement.
func DepuisPreuve(brut []byte, nomSite, protocole string) []map[string]any {
	brut = bytes.Trim(brut, " \t\n\r\v\f")
	d := charger(brut)
	pp, okp := portPublic[protocole]
	if d == nil || !okp {
		return nil
	}
	t := tUTC(d["t"])
	essais, ok1 := entier(d["essais"], 0, 1<<53)
	fuites, ok2 := entier(d["fuites"], 0, 1<<53)
	if t == "" || !ok1 || !ok2 {
		return nil
	}
	em := empreinteBrute(brut)
	don := map[string]any{"prouve": d["prouve"] == true, "essais": essais, "fuites": fuites}
	if v, ok := d["motif"].(string); ok && v != "" {
		don["motif"] = Assainir(v, 128)
	}
	return Sceller([]map[string]any{{"version": Version, "id": idAdapte(FormatPreuve, brut, 0), "t": t,
		"capteur": map[string]any{"nom": "sas-" + protocole, "protocole": protocole, "port": pp, "site": site(nomSite)},
		"session": "preuve-" + em[:12], "type": "preuve_isolement", "donnees": don,
		"origine": map[string]any{"format": FormatPreuve, "empreinte": em}}})
}

// ------------------------------------------------------------------ banc_rapport (#4574)

func dans(v any, permis []string) bool {
	s, ok := v.(string)
	if !ok {
		return false
	}
	for _, p := range permis {
		if s == p {
			return true
		}
	}
	return false
}

// validerBanc : champs du rapport d'un passage au banc simulateur ; mêmes règles que le jumeau Python.
func validerBanc(k string, v any) []string {
	pre := "donnees." + k
	switch k {
	case "arch":
		if !dans(v, bancArchs) {
			return []string{pre + " : architecture hors vocabulaire"}
		}
	case "issue":
		if !dans(v, bancIssues) {
			return []string{pre + " : fin, echeance ou erreur attendu"}
		}
	case "duree_s":
		if _, ok := entier(v, 0, BancDureeMax); !ok {
			return []string{pre + fmt.Sprintf(" : entier de 0 à %d attendu", BancDureeMax)}
		}
	case "appels":
		if _, ok := entier(v, 0, 1<<53); !ok {
			return []string{pre + " : entier positif attendu"}
		}
	case "fichiers":
		return bancListe(pre, v, []string{"chemin", "sha256", "taille"}, func(m map[string]any) []string {
			return append(append(bancChaine(pre, m, "chemin"), bancSHA(pre, m, "sha256")...), bancEntier(pre, m, "taille", 1<<53)...)
		})
	case "flux":
		return bancListe(pre, v, []string{"proto", "dest", "port", "octets", "verdict"}, func(m map[string]any) []string {
			e := append(bancChaine(pre, m, "dest"), bancEntier(pre, m, "port", 65535)...)
			e = append(e, bancEntier(pre, m, "octets", 1<<53)...)
			if !dans(m["proto"], bancProtos) {
				e = append(e, pre+".proto : hors vocabulaire")
			}
			if !dans(m["verdict"], bancVerdicts) {
				e = append(e, pre+".verdict : relaye, puits ou refuse attendu")
			}
			return e
		})
	case "charges":
		return bancListe(pre, v, []string{"sha256", "evid", "url_assainie"}, func(m map[string]any) []string {
			e := append(bancSHA(pre, m, "sha256"), bancChaine(pre, m, "url_assainie")...)
			if !correspond(m["evid"], reEvid) {
				e = append(e, pre+".evid invalide")
			}
			return e
		})
	}
	return nil
}

func bancListe(pre string, v any, cles []string, f func(map[string]any) []string) []string {
	var l []any
	switch x := v.(type) {
	case []any:
		l = x
	case []map[string]any:
		for _, m := range x {
			l = append(l, m)
		}
	default:
		return []string{fmt.Sprintf("%s : liste d'au plus %d attendue", pre, BancListeMax)}
	}
	if len(l) > BancListeMax {
		return []string{fmt.Sprintf("%s : liste d'au plus %d attendue", pre, BancListeMax)}
	}
	var e []string
	for _, x := range l {
		m, ok := x.(map[string]any)
		if ok {
			for _, c := range cles {
				if _, present := m[c]; !present {
					ok = false
				}
			}
			if _, ok2 := objet(m, cles...); !ok2 {
				ok = false
			}
		}
		if !ok {
			e = append(e, pre+" : entrée invalide")
			continue
		}
		e = append(e, f(m)...)
	}
	return e
}

func bancChaine(pre string, m map[string]any, c string) []string {
	if err := chaineInvalide(m[c], BancChaine); err != "" {
		return []string{pre + "." + c + " : " + err}
	}
	return nil
}

func bancSHA(pre string, m map[string]any, c string) []string {
	if !correspond(m[c], reSHA) {
		return []string{pre + "." + c + " : 64 hex attendus"}
	}
	return nil
}

func bancEntier(pre string, m map[string]any, c string, haut int64) []string {
	if _, ok := entier(m[c], 0, haut); !ok {
		return []string{pre + "." + c + " : entier invalide"}
	}
	return nil
}
