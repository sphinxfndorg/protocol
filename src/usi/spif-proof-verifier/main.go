// Copyright (c) 2024-present Sphinx Core Dev
// SPDX-License-Identifier: MIT

// Command spif-proof-verifier exposes the authenticated SPIF ownership-proof
// endpoint. Put it behind Cloudflare Tunnel/Access and keep its listener on
// loopback; it is not intended to be exposed directly to the public Internet.
package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/sphinxfndorg/protocol/src/usi/spifproof"
)

func main() {
	token := os.Getenv("SPIF_VERIFIER_TOKEN")
	environment := os.Getenv("SPIF_ENVIRONMENT")
	siteDomain, err := spifproof.SiteDomainForEnvironment(environment)
	if err != nil {
		log.Fatal("SPIF_ENVIRONMENT must be production or staging")
	}
	if os.Getenv("SPIF_SITE_DOMAIN") != siteDomain {
		log.Fatalf("SPIF_SITE_DOMAIN must be %s for %s", siteDomain, environment)
	}
	chainID, err := strconv.ParseUint(os.Getenv("SPHINX_CHAIN_ID"), 10, 64)
	if err != nil || chainID == 0 {
		log.Fatal("SPHINX_CHAIN_ID must be set to the trusted chain ID")
	}
	if len(token) < 32 {
		log.Fatal("SPIF_VERIFIER_TOKEN must be a random secret of at least 32 bytes")
	}

	replayPath := os.Getenv("SPIF_REPLAY_DB")
	if replayPath == "" {
		home, homeErr := os.UserHomeDir()
		if homeErr != nil {
			log.Fatalf("resolve home directory: %v", homeErr)
		}
		replayPath = filepath.Join(home, ".sphinx", "spif-proof-verifier", "replay")
	}
	if err := os.MkdirAll(filepath.Dir(replayPath), 0700); err != nil {
		log.Fatalf("create replay-store directory: %v", err)
	}
	if err := os.Chmod(filepath.Dir(replayPath), 0700); err != nil {
		log.Fatalf("secure replay-store directory: %v", err)
	}
	replay, err := spifproof.OpenLevelDBReplayStore(replayPath)
	if err != nil {
		log.Fatal(err)
	}
	defer replay.Close()
	verifier, err := spifproof.NewVerifier(token, chainID, siteDomain, replay)
	if err != nil {
		log.Fatal(err)
	}

	addr := os.Getenv("SPIF_VERIFIER_ADDR")
	if addr == "" {
		addr = "127.0.0.1:8787"
	}
	server := &http.Server{
		Addr: addr, Handler: verifier,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      2 * time.Minute,
		IdleTimeout:       30 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		ticker := time.NewTicker(time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				if err := replay.PruneExpired(time.Now().Unix()); err != nil {
					log.Printf("replay-store pruning failed: %v", err)
				}
			case <-ctx.Done():
				return
			}
		}
	}()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownCtx)
	}()

	log.Printf("SPIF proof verifier listening on %s for %s (%s), chain %d", addr, environment, siteDomain, chainID)
	err = server.ListenAndServe()
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}
