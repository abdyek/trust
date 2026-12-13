package trust

import (
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"
)

// crossKindVerifier returns the Verify method of the verifier of the kind
// that is built with publicKey.
func crossKindVerifier(t *testing.T, kind, publicKey string) func(file, sig []byte, ref string) error {
	t.Helper()
	switch kind {
	case "contract":
		v, err := NewContractVerifier(publicKey)
		if err != nil {
			t.Fatalf("NewContractVerifier: %v", err)
		}
		return v.Verify
	case "embed":
		v, err := NewEmbedVerifier(publicKey)
		if err != nil {
			t.Fatalf("NewEmbedVerifier: %v", err)
		}
		return v.Verify
	case "release":
		v, err := NewReleaseVerifier(publicKey)
		if err != nil {
			t.Fatalf("NewReleaseVerifier: %v", err)
		}
		return v.Verify
	default:
		t.Fatalf("unknown kind %q", kind)
		return nil
	}
}

// TestVerifyRejectsAnotherKind checks that a signature of one kind is
// rejected by the verifiers of the other kinds, even when the same key signs
// the file and the reference of the file is the one the other verifier is
// asked for.
func TestVerifyRejectsAnotherKind(t *testing.T) {
	keyID, pub, priv := newTestKey(t)
	publicKey := publicKeyString(keyID, pub)

	tests := []struct {
		name     string
		trusted  string
		ref      string
		file     []byte
		checkers []string
	}{
		{
			name:     "contract signature checked by embed and release",
			trusted:  "contract umono/page@v0.1",
			ref:      "umono/page@v0.1",
			file:     []byte("name = \"umono/page\"\nversion = \"0.1\"\n"),
			checkers: []string{"embed", "release"},
		},
		{
			name:     "embed signature checked by contract and release",
			trusted:  "embed umono/youtube@v1.0",
			ref:      "umono/youtube@v1.0",
			file:     []byte("name = \"umono/youtube\"\nversion = \"1.0\"\n"),
			checkers: []string{"contract", "release"},
		},
		{
			name:     "release signature checked by contract and embed",
			trusted:  "release cli@v0.6.0",
			ref:      "cli@v0.6.0",
			file:     []byte("e3b0c442  cli\n"),
			checkers: []string{"contract", "embed"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sig := signFile("ED", keyID, priv, tc.file, tc.trusted)

			for _, kind := range tc.checkers {
				t.Run(kind, func(t *testing.T) {
					verify := crossKindVerifier(t, kind, publicKey)

					err := verify(tc.file, []byte(sig), tc.ref)
					if err == nil {
						t.Fatal("verify: no error")
					}
					if !errors.Is(err, ErrSignature) {
						t.Fatalf("verify: %v, want ErrSignature", err)
					}
					if !strings.Contains(err.Error(), "trusted comment must be") {
						t.Fatalf("verify: %v, want error containing %q", err, "trusted comment must be")
					}
				})
			}
		})
	}
}

// TestVerifyRejectsAnotherKey checks that a signature of one key is rejected
// by a verifier that holds another key, both when the key ids differ and
// when they are equal.
func TestVerifyRejectsAnotherKey(t *testing.T) {
	keyIDA, _, privA := newTestKey(t)
	pubB, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}

	// the key id of the key B that differs from the key id of the key A
	var otherKeyID [8]byte
	copy(otherKeyID[:], keyIDA[:])
	otherKeyID[0] = 0xff

	file := []byte("e3b0c442  umono\n")
	sig := signFile("ED", keyIDA, privA, file, "release umono@v0.11.0")

	tests := []struct {
		name      string
		publicKey string
		want      string
	}{
		{
			name:      "another key id",
			publicKey: publicKeyString(otherKeyID, pubB),
			want:      "key id does not match",
		},
		{
			name:      "same key id",
			publicKey: publicKeyString(keyIDA, pubB),
			want:      "signature does not match the file",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			v, err := NewReleaseVerifier(tc.publicKey)
			if err != nil {
				t.Fatalf("NewReleaseVerifier: %v", err)
			}

			verifyErr := v.Verify(file, []byte(sig), "umono@v0.11.0")
			if verifyErr == nil {
				t.Fatal("verify: no error")
			}
			if !errors.Is(verifyErr, ErrSignature) {
				t.Fatalf("verify: %v, want ErrSignature", verifyErr)
			}
			if !strings.Contains(verifyErr.Error(), tc.want) {
				t.Fatalf("verify: %v, want error containing %q", verifyErr, tc.want)
			}
		})
	}
}

// TestEmbeddedVerifiersRejectTestKey checks that the verifiers that hold the
// embedded keys reject a signature that a test key made, both when the
// signature carries the test key id and when it carries the key id of the
// embedded key.
func TestEmbeddedVerifiersRejectTestKey(t *testing.T) {
	registry, err := parsePublicKey(registryPublicKey)
	if err != nil {
		t.Fatalf("parsePublicKey: %v", err)
	}
	release, err := parsePublicKey(releasePublicKey)
	if err != nil {
		t.Fatalf("parsePublicKey: %v", err)
	}

	testID, _, priv := newTestKey(t)

	tests := []struct {
		name       string
		verify     func(file, sig []byte, ref string) error
		embeddedID [8]byte
		trusted    string
		ref        string
		file       []byte
	}{
		{
			name:       "contract",
			verify:     Contract().Verify,
			embeddedID: registry.id,
			trusted:    "contract umono/page@v0.1",
			ref:        "umono/page@v0.1",
			file:       []byte("name = \"umono/page\"\nversion = \"0.1\"\n"),
		},
		{
			name:       "embed",
			verify:     Embed().Verify,
			embeddedID: registry.id,
			trusted:    "embed umono/youtube@v1.0",
			ref:        "umono/youtube@v1.0",
			file:       []byte("name = \"umono/youtube\"\nversion = \"1.0\"\n"),
		},
		{
			name:       "release",
			verify:     Release().Verify,
			embeddedID: release.id,
			trusted:    "release umono@v0.11.0",
			ref:        "umono@v0.11.0",
			file:       []byte("e3b0c442  umono\n"),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			for _, sub := range []struct {
				name  string
				keyID [8]byte
				want  string
			}{
				{name: "test key id", keyID: testID, want: "key id does not match"},
				{name: "embedded key id", keyID: tc.embeddedID, want: "signature does not match the file"},
			} {
				t.Run(sub.name, func(t *testing.T) {
					sig := signFile("ED", sub.keyID, priv, tc.file, tc.trusted)

					err := tc.verify(tc.file, []byte(sig), tc.ref)
					if err == nil {
						t.Fatal("verify: no error")
					}
					if !errors.Is(err, ErrSignature) {
						t.Fatalf("verify: %v, want ErrSignature", err)
					}
					if !strings.Contains(err.Error(), sub.want) {
						t.Fatalf("verify: %v, want error containing %q", err, sub.want)
					}
				})
			}
		})
	}
}
