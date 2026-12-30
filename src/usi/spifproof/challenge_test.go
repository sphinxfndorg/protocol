// Copyright (c) 2024-present Sphinx Core Dev
// SPDX-License-Identifier: MIT

package spifproof

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"time"
)

func testChallenge(now time.Time) string {
	return strings.Join([]string{
		DomainPrefix,
		"site=" + SiteDomain,
		"chain_id=7331",
		"investor_id=123e4567-e89b-42d3-a456-426614174000",
		"spif_address=SPIF " + strings.Repeat("ABCD ", 15) + "ABCD",
		"challenge_id=123e4567-e89b-42d3-a456-426614174001",
		"nonce=" + base64.RawURLEncoding.EncodeToString(make([]byte, 32)),
		fmt.Sprintf("expires_at=%d", now.Add(ChallengeTTL).Unix()),
	}, "\n")
}

func TestParseChallengeStrictCanonicalFields(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	valid := testChallenge(now)
	if _, err := ParseChallenge(valid, 7331, SiteDomain, now); err != nil {
		t.Fatalf("valid challenge rejected: %v", err)
	}
	cases := map[string]string{
		"wrong domain":         strings.Replace(valid, DomainPrefix, "SPHINX:TRANSACTION:V1", 1),
		"wrong site":           strings.Replace(valid, "site="+SiteDomain, "site=attacker.example", 1),
		"wrong chain":          strings.Replace(valid, "chain_id=7331", "chain_id=73310", 1),
		"duplicate field":      strings.Replace(valid, "site="+SiteDomain, "chain_id=7331\nsite="+SiteDomain, 1),
		"reordered fields":     strings.Replace(valid, "site="+SiteDomain+"\nchain_id=7331", "chain_id=7331\nsite="+SiteDomain, 1),
		"noncanonical address": strings.Replace(valid, "SPIF ", "SPIF", 1),
		"expired":              strings.Replace(valid, fmt.Sprintf("expires_at=%d", now.Add(ChallengeTTL).Unix()), fmt.Sprintf("expires_at=%d", now.Unix()-1), 1),
		"extra line":           valid + "\nextra=value",
		"carriage return":      strings.Replace(valid, "\n", "\r\n", 1),
	}
	for name, text := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseChallenge(text, 7331, SiteDomain, now); err == nil {
				t.Fatal("malformed challenge was accepted")
			}
		})
	}
}

func TestChallengeSiteDomainsAreEnvironmentScoped(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	staging := strings.Replace(testChallenge(now), "site="+SiteDomain, "site="+StagingSiteDomain, 1)
	if _, err := ParseChallenge(staging, 7331, SiteDomain, now); err == nil {
		t.Fatal("production configuration accepted a staging challenge")
	}
	if _, err := ParseChallenge(staging, 7331, StagingSiteDomain, now); err != nil {
		t.Fatalf("staging configuration rejected its own challenge: %v", err)
	}
	if _, err := ParseChallenge(staging, 7331, "preview.example", now); err == nil {
		t.Fatal("an unlisted site domain was accepted")
	}
	if _, err := ParseChallenge(staging, 7331, "", now); err == nil {
		t.Fatal("empty expected site domain was accepted")
	}
	for _, legacy := range []string{"spx.sphinxfnd.org", "spx-staging.sphinxfnd.org"} {
		legacyChallenge := strings.Replace(testChallenge(now), "site="+SiteDomain, "site="+legacy, 1)
		if _, err := ParseChallenge(legacyChallenge, 7331, legacy, now); err == nil {
			t.Fatalf("legacy site domain %q was accepted", legacy)
		}
	}
	for environment, expected := range map[string]string{"production": SiteDomain, "staging": StagingSiteDomain} {
		got, err := SiteDomainForEnvironment(environment)
		if err != nil || got != expected {
			t.Fatalf("SiteDomainForEnvironment(%q) = %q, %v; want %q", environment, got, err, expected)
		}
	}
	if _, err := SiteDomainForEnvironment("preview"); err == nil {
		t.Fatal("unknown verifier environment was accepted")
	}
}
