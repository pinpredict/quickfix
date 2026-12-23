// Copyright (c) quickfixengine.org  All rights reserved.
//
// This file may be distributed under the terms of the quickfixengine.org
// license as defined by quickfixengine.org and appearing in the file
// LICENSE included in the packaging of this file.
//
// This file is provided AS IS with NO WARRANTY OF ANY KIND, INCLUDING
// THE WARRANTY OF DESIGN, MERCHANTABILITY AND FITNESS FOR A
// PARTICULAR PURPOSE.
//
// See http://www.quickfixengine.org/LICENSE for licensing information.
//
// Contact ask@quickfixengine.org if any conditions of this licensing
// are not clear to you.

package quickfix

import (
	"bufio"
	"crypto/tls"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/quickfixgo/quickfix/config"
)

// acceptSilently accepts connections on ln and never writes to them, so a TLS handshake on one is
// never answered. Each connection is reported once its ClientHello has started to arrive, and closed
// when the test ends.
func acceptSilently(t *testing.T, ln net.Listener) <-chan struct{} {
	t.Helper()
	handshaking := make(chan struct{}, 16)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = conn.Close() })
			if _, err := conn.Read(make([]byte, 1)); err != nil {
				return
			}
			handshaking <- struct{}{}
		}
	}()
	return handshaking
}

func startTLSInitiator(t *testing.T, app Application, ln net.Listener, sender, target string, extra map[string]string) *Initiator {
	t.Helper()
	settings := map[string]string{config.SocketUseSSL: "Y", config.SocketInsecureSkipVerify: "Y"}
	for k, v := range extra {
		settings[k] = v
	}
	initiator, err := NewInitiator(app, NewMemoryStoreFactory(), initiatorSettings(t, ln, sender, target, settings), NewNullLogFactory())
	require.NoError(t, err)
	require.NoError(t, initiator.Start())
	return initiator
}

func stopInitiator(initiator *Initiator) <-chan struct{} {
	stopped := make(chan struct{})
	go func() {
		initiator.Stop()
		close(stopped)
	}()
	return stopped
}

func TestInitiatorStopCancelsAnUnansweredTLSHandshake(t *testing.T) {
	ln := listenLoopback(t)
	handshaking := acceptSilently(t, ln)

	// Longer than failAfter, so only Stop can end the handshake in time.
	initiator := startTLSInitiator(t, newSocketTestApp(), ln, "HSS_INI", "HSS_ACC", map[string]string{config.LogonTimeout: "1h"})

	waitFor(t, handshaking, "the TLS handshake to start")
	waitFor(t, stopInitiator(initiator), "Stop to return")
}

func TestInitiatorRetriesAnUnansweredTLSHandshake(t *testing.T) {
	tests := []struct {
		name     string
		id       string
		settings map[string]string
	}{
		{"SocketTimeout", "HSR_SOCKET", map[string]string{config.SocketTimeout: "200ms", config.LogonTimeout: "1h"}},
		{"LogonTimeout when SocketTimeout is unset", "HSR_LOGON", map[string]string{config.LogonTimeout: "200ms"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ln := listenLoopback(t)
			handshaking := acceptSilently(t, ln)

			tt.settings[config.ReconnectInterval] = "1"
			initiator := startTLSInitiator(t, newSocketTestApp(), ln, tt.id+"_INI", tt.id+"_ACC", tt.settings)

			waitFor(t, handshaking, "the first TLS handshake to start")
			waitFor(t, handshaking, "a second attempt after the first timed out")
			waitFor(t, stopInitiator(initiator), "Stop to return")
		})
	}
}

// The timeout covers the handshake only: a session that logs on over TLS stays up after it elapses.
func TestInitiatorTLSHandshakeTimeoutDoesNotOutliveTheHandshake(t *testing.T) {
	const handshakeTimeout = time.Second

	cert, err := tls.LoadX509KeyPair("_test_data/localhost.crt", "_test_data/localhost.key")
	require.NoError(t, err)
	ln := listenLoopback(t)

	release := make(chan struct{})
	defer close(release)
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			return
		}
		conn := tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
		defer conn.Close()
		if _, err := newParser(bufio.NewReader(conn)).ReadMessage(); err != nil {
			return
		}
		if _, err := conn.Write(rawLogon("HSO_ACC", "HSO_INI", 1)); err != nil {
			return
		}
		<-release
	}()

	app := newSocketTestApp()
	initiator := startTLSInitiator(t, app, ln, "HSO_INI", "HSO_ACC", map[string]string{
		config.SocketTimeout: handshakeTimeout.String(),
		config.LogoutTimeout: "1",
	})
	defer initiator.Stop()

	waitFor(t, app.logon, "logon")
	select {
	case <-app.logout:
		t.Fatal("the session was dropped when the handshake timeout elapsed")
	case <-time.After(2 * handshakeTimeout):
	}
}
