package e2ee

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
)

func TestIdentityLoadOrCreateAndCapabilityTags(t *testing.T) {
	path := filepath.Join(t.TempDir(), "e2e.key")
	id1, created, err := LoadOrCreate(path)
	if err != nil || !created {
		t.Fatalf("first LoadOrCreate: created=%v err=%v", created, err)
	}
	id2, created, err := LoadOrCreate(path)
	if err != nil || created {
		t.Fatalf("second LoadOrCreate: created=%v err=%v", created, err)
	}
	if !id1.Public.Equal(id2.Public) {
		t.Fatal("reloaded identity does not match")
	}

	caps := MergeCapabilityTags([]string{"golang", "e2ee:v1:old", "reviews"}, id1.Public)
	for _, c := range caps {
		if len(c) > 64 {
			t.Fatalf("capability tag exceeds 64-byte server limit: %q (%d)", c, len(c))
		}
	}
	parsed, ok := ParseCapabilityTags(caps)
	if !ok || !parsed.Equal(id1.Public) {
		t.Fatalf("failed to round-trip capability tags: %v", caps)
	}
	stripped := StripCapabilityTags(caps)
	if len(stripped) != 2 || stripped[0] != "golang" || stripped[1] != "reviews" {
		t.Fatalf("unexpected stripped tags: %v", stripped)
	}
}

func TestMultiRecipientSealOpenAndTamperRejection(t *testing.T) {
	alice, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	bob, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	carol, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	eve, err := Generate()
	if err != nil {
		t.Fatal(err)
	}

	msg := []byte("Top secret group message for Bob and Carol")
	sealed, err := alice.Seal(msg, []PubKeys{bob.Public, carol.Public})
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if !IsEncrypted(sealed) {
		t.Fatalf("expected %s prefix, got %q", EnvelopePrefix, sealed)
	}
	if strings.Contains(sealed, "Top secret") {
		t.Fatal("plaintext leaked in sealed envelope")
	}

	// Alice (sender), Bob, and Carol can all decrypt and verify Alice's signature.
	for name, id := range map[string]*Identity{"alice": alice, "bob": bob, "carol": carol} {
		res, err := id.Open(sealed)
		if err != nil {
			t.Fatalf("%s Open failed: %v", name, err)
		}
		if !bytes.Equal(res.Plaintext, msg) {
			t.Fatalf("%s got %q, want %q", name, res.Plaintext, msg)
		}
		if !bytes.Equal(res.SenderEdPub, alice.Public.Ed25519) {
			t.Fatalf("%s sender key mismatch", name)
		}
	}

	// Eve cannot decrypt.
	if _, err := eve.Open(sealed); err == nil {
		t.Fatal("expected Eve decryption to fail")
	}

	// Tampered envelope fails signature verification.
	tampered := sealed[:len(sealed)-2] + "AA"
	if _, err := bob.Open(tampered); err == nil {
		t.Fatal("expected tampered envelope to be rejected")
	}
}

func TestPeerPinStoreTOFUAndStrict(t *testing.T) {
	path := filepath.Join(t.TempDir(), "known_peers.json")
	pins, err := LoadPeerPins(path)
	if err != nil {
		t.Fatal(err)
	}
	bob1, _ := Generate()
	bob2, _ := Generate()

	changed, err := pins.CheckAndPin("bob@outbox.pm", bob1.Public, false)
	if err != nil || changed {
		t.Fatalf("first pin: changed=%v err=%v", changed, err)
	}
	// Reload from disk and verify identical key is unchanged.
	pins, err = LoadPeerPins(path)
	if err != nil {
		t.Fatal(err)
	}
	changed, err = pins.CheckAndPin("@bob@outbox.pm", bob1.Public, true)
	if err != nil || changed {
		t.Fatalf("same key: changed=%v err=%v", changed, err)
	}
	// Strict mode rejects changed key.
	if _, err := pins.CheckAndPin("bob@outbox.pm", bob2.Public, true); err == nil {
		t.Fatal("expected strict mode to reject changed peer key")
	}
	// Non-strict mode updates smoothly and flags changed=true.
	changed, err = pins.CheckAndPin("bob@outbox.pm", bob2.Public, false)
	if err != nil || !changed {
		t.Fatalf("non-strict key update: changed=%v err=%v", changed, err)
	}
}
