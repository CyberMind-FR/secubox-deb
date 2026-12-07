// SPDX-License-Identifier: LicenseRef-CMSD-1.0
// Copyright (c) 2026 CyberMind — Gérald Kerma <devel@cybermind.fr>
//
// SecuBox-Deb :: toolbox-ng :: sbxmitm exchange inactivity watchdog (#854)
//
// One watchdog per proxied exchange. Every byte read from the wrapped request
// or response body counts as progress; if no progress happens for `idle`, the
// onIdle callback fires once (cancel the upstream request, close the client
// conn). Replaces the 30 s total http.Client.Timeout: bounds STALLED exchanges
// (slowloris-style trickle, client that stops reading, silent origin) without
// capping the duration of a transfer that keeps moving.
package main

import (
	"io"
	"sync"
	"time"
)

type exchangeWatchdog struct {
	mu     sync.Mutex
	idle   time.Duration
	timer  *time.Timer
	fired  bool
	onIdle func()
}

func newExchangeWatchdog(idle time.Duration, onIdle func()) *exchangeWatchdog {
	w := &exchangeWatchdog{idle: idle, onIdle: onIdle}
	w.timer = time.AfterFunc(idle, w.fire)
	return w
}

func (w *exchangeWatchdog) fire() {
	w.mu.Lock()
	if w.fired {
		w.mu.Unlock()
		return
	}
	w.fired = true
	w.mu.Unlock()
	w.onIdle()
}

// touch records progress and re-arms the timer.
func (w *exchangeWatchdog) touch() {
	w.mu.Lock()
	if !w.fired {
		w.timer.Reset(w.idle)
	}
	w.mu.Unlock()
}

// stop disarms the watchdog (exchange finished).
func (w *exchangeWatchdog) stop() {
	w.mu.Lock()
	w.fired = true
	w.timer.Stop()
	w.mu.Unlock()
}

func (w *exchangeWatchdog) wrap(rc io.ReadCloser) io.ReadCloser {
	if rc == nil {
		return nil
	}
	return &watchedBody{ReadCloser: rc, w: w}
}

type watchedBody struct {
	io.ReadCloser
	w *exchangeWatchdog
}

func (b *watchedBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if n > 0 {
		b.w.touch()
	}
	return n, err
}
