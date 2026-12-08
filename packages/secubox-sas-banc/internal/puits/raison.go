// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package puits

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"syscall"
)

// Raisons d'un refus de relais (#4574, passage du loader sur gk6) : sans elles, « refuse » ne disait pas si le quota
// était atteint ou si le serveur de distribution ne répondait plus. Toutes enveloppent ErrRefuse.
var (
	ErrNom            = fmt.Errorf("%w : nom invalide", ErrRefuse)
	ErrNonPublique    = fmt.Errorf("%w : adresse non publique", ErrRefuse)
	ErrResolutionsMax = fmt.Errorf("%w : résolutions épuisées", ErrRefuse)
	ErrResolution     = fmt.Errorf("%w : résolution sans adresse IPv4 publique", ErrRefuse)
	ErrPortAmont      = fmt.Errorf("%w : port amont refusé", ErrRefuse)
)

// raisonErreur : code court, stable, journalisé avec le verdict « refuse » (champ raison de flux.jsonl).
func raisonErreur(err error) string {
	var ne net.Error
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrNom):
		return "nom_invalide"
	case errors.Is(err, ErrNonPublique):
		return "adresse_non_publique"
	case errors.Is(err, ErrResolutionsMax):
		return "resolutions_max"
	case errors.Is(err, ErrResolution):
		return "resolution_echec"
	case errors.Is(err, ErrPortAmont):
		return "port_refuse"
	case errors.Is(err, ErrTropGrand):
		return "trop_grand"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "amont_refus"
	case errors.Is(err, syscall.ECONNRESET):
		return "amont_coupe"
	case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH):
		return "amont_injoignable"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return "amont_delai"
	case errors.Is(err, ErrRefuse):
		return "refuse"
	case strings.HasPrefix(err.Error(), "FTP "):
		return "amont_ftp_" + strings.TrimPrefix(err.Error(), "FTP ")
	}
	return "amont_erreur"
}
