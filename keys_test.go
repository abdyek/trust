package trust

import (
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
)

func TestEmbeddedPublicKeys(t *testing.T) {
	tests := []struct {
		name   string
		key    string
		wantID string
	}{
		{
			name:   "registry public key",
			key:    registryPublicKey,
			wantID: "FF93F835DAA967E3",
		},
		{
			name:   "release public key",
			key:    releasePublicKey,
			wantID: "5DA0920628428106",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			key, err := parsePublicKey(tc.key)
			if err != nil {
				t.Fatalf("parsePublicKey: %v", err)
			}
			if len(key.key) != 32 {
				t.Fatalf("public key length = %d, want 32", len(key.key))
			}
			reversed := make([]byte, len(key.id))
			for i := range key.id {
				reversed[i] = key.id[len(key.id)-1-i]
			}
			if got := strings.ToUpper(hex.EncodeToString(reversed)); got != tc.wantID {
				t.Fatalf("key id = %s, want %s", got, tc.wantID)
			}
		})
	}
}

func TestEmbeddedPublicKeysDiffer(t *testing.T) {
	registry, err := parsePublicKey(registryPublicKey)
	if err != nil {
		t.Fatalf("parsePublicKey: %v", err)
	}
	release, err := parsePublicKey(releasePublicKey)
	if err != nil {
		t.Fatalf("parsePublicKey: %v", err)
	}
	if registry.id == release.id {
		t.Fatalf("key ids are equal: %s", strings.ToUpper(hex.EncodeToString(registry.id[:])))
	}
	if registry.key.Equal(release.key) {
		t.Fatal("public keys are equal")
	}
}

func TestParsePublicKeyRejects(t *testing.T) {
	tooShort := base64.StdEncoding.EncodeToString(make([]byte, 41))
	wrongAlgorithm := base64.StdEncoding.EncodeToString(append([]byte("ED"), make([]byte, 40)...))

	tests := []struct {
		name string
		key  string
		want string
	}{
		{
			name: "not base64",
			key:  "!!!",
			want: "invalid base64",
		},
		{
			name: "decodes to 41 bytes",
			key:  tooShort,
			want: "must be 42 bytes",
		},
		{
			name: "algorithm is ED",
			key:  wrongAlgorithm,
			want: "algorithm must be Ed",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parsePublicKey(tc.key)
			if err == nil {
				t.Fatal("parsePublicKey: no error")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("parsePublicKey: %v, want error containing %q", err, tc.want)
			}
		})
	}
}
