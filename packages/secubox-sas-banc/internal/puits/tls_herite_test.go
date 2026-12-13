// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package puits

import (
	"crypto/tls"
	"net"
	"testing"
)

// #4666 : un client de robot qui ne propose que des suites à échange RSA (ou ECDHE-RSA en CBC) doit aboutir.
func TestPuitsTLSClientHerite(t *testing.T) {
	ec, err := certificatAutosigne()
	if err != nil {
		t.Fatal(err)
	}
	rs, err := certificatAutosigneRSA()
	if err != nil {
		t.Fatal(err)
	}
	conf := &tls.Config{Certificates: []tls.Certificate{ec, rs}, MinVersion: tls.VersionTLS10, CipherSuites: suitesHeritees()}
	for _, suite := range []uint16{tls.TLS_RSA_WITH_AES_128_CBC_SHA, tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256} {
		ln, err := tls.Listen("tcp4", "127.0.0.1:0", conf)
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			c, err := ln.Accept()
			if err == nil {
				_ = c.(*tls.Conn).Handshake()
				c.Close()
			}
		}()
		c, err := tls.Dial("tcp4", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true, //nolint:gosec
			MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{suite}})
		if err != nil {
			t.Errorf("suite %s : %v", tls.CipherSuiteName(suite), err)
		} else {
			c.Close()
		}
		ln.Close()
		_ = net.ErrClosed
	}
}
