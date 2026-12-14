// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
// Source-Disclosed License — All rights reserved except as expressly granted.
// See LICENCE-CMSD-1.0.md for terms.

package puits

import (
	"net"
	"testing"
	"time"
)

// #4666 : une connexion bornée se déballe jusqu'au *net.TCPConn (avant : errOrigDst, C2 sur 443 jamais relayé).
func TestOrigDstSysDeballeBorne(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, _ := net.Dial("tcp4", ln.Addr().String())
		if c != nil {
			defer c.Close()
			time.Sleep(time.Second)
		}
	}()
	c, err := borne(ln).Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, err = origDstSys(c)
	if err == errOrigDst {
		t.Fatal("connexion bornée non déballée")
	}
}
