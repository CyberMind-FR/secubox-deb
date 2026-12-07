// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
//
// SecuBox-Deb :: toolbox-ng :: sbxmitm exchange watchdog tests (#854)
package main

import (
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Steady progress longer than `idle` never fires; silence afterwards does.
func TestExchangeWatchdogProgressThenStall(t *testing.T) {
	var fired atomic.Int32
	w := newExchangeWatchdog(150*time.Millisecond, func() { fired.Add(1) })
	defer w.stop()
	body := w.wrap(io.NopCloser(strings.NewReader(strings.Repeat("x", 10))))
	buf := make([]byte, 1)
	for i := 0; i < 10; i++ { // 10 x 50 ms = 500 ms > idle, never idle > 50 ms
		if _, err := body.Read(buf); err != nil {
			t.Fatal(err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if fired.Load() != 0 {
		t.Fatal("watchdog fired during an active transfer")
	}
	time.Sleep(400 * time.Millisecond)
	if fired.Load() != 1 {
		t.Fatalf("stalled exchange: fired=%d, want exactly 1", fired.Load())
	}
}

// stop() before the deadline means it never fires.
func TestExchangeWatchdogStop(t *testing.T) {
	var fired atomic.Int32
	w := newExchangeWatchdog(50*time.Millisecond, func() { fired.Add(1) })
	w.stop()
	time.Sleep(150 * time.Millisecond)
	if fired.Load() != 0 {
		t.Fatal("stopped watchdog fired")
	}
}
