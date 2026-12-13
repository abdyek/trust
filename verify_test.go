package trust

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/blake2b"
)

// newTestKey returns a fresh Ed25519 key pair together with the fixed key id
// 01 02 03 04 05 06 07 08 that the test signature files carry.
func newTestKey(t *testing.T) ([8]byte, ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	var keyID [8]byte
	for i := range keyID {
		keyID[i] = byte(i + 1)
	}
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	return keyID, pub, priv
}

// publicKeyString returns the second line of a minisign .pub file that holds
// the key id and the public key: the base64 of "Ed", the key id and the
// public key.
func publicKeyString(keyID [8]byte, pub ed25519.PublicKey) string {
	raw := make([]byte, 0, 2+len(keyID)+len(pub))
	raw = append(raw, "Ed"...)
	raw = append(raw, keyID[:]...)
	raw = append(raw, pub...)
	return base64.StdEncoding.EncodeToString(raw)
}

// signFile builds a minisign signature file for file that carries the
// trusted comment trusted.
func signFile(alg string, keyID [8]byte, priv ed25519.PrivateKey, file []byte, trusted string) string {
	hash := blake2b.Sum512(file)
	sig := ed25519.Sign(priv, hash[:])

	raw := make([]byte, 0, 2+len(keyID)+len(sig))
	raw = append(raw, alg...)
	raw = append(raw, keyID[:]...)
	raw = append(raw, sig...)

	message := make([]byte, 0, len(sig)+len(trusted))
	message = append(message, sig...)
	message = append(message, trusted...)
	global := ed25519.Sign(priv, message)

	lines := []string{
		"untrusted comment: test",
		base64.StdEncoding.EncodeToString(raw),
		"trusted comment: " + trusted,
		base64.StdEncoding.EncodeToString(global),
	}
	return strings.Join(lines, "\n") + "\n"
}

// sigLines splits a signature file into its lines.
func sigLines(file string) []string {
	return strings.Split(strings.TrimSuffix(file, "\n"), "\n")
}

// sigFile joins lines back into a signature file.
func sigFile(lines []string) string {
	return strings.Join(lines, "\n") + "\n"
}

// kinds holds the kinds of signed files the verifiers check. Every kind has
// its own trusted comment prefix and its own reference.
var kinds = []struct {
	name      string
	ref       string
	newVerify func(t *testing.T, publicKey string) func(file, sig []byte, ref string) error
}{
	{
		name: "contract",
		ref:  "umono/page@v0.1",
		newVerify: func(t *testing.T, publicKey string) func(file, sig []byte, ref string) error {
			t.Helper()
			v, err := NewContractVerifier(publicKey)
			if err != nil {
				t.Fatalf("NewContractVerifier: %v", err)
			}
			return v.Verify
		},
	},
	{
		name: "embed",
		ref:  "umono/youtube@v1.0",
		newVerify: func(t *testing.T, publicKey string) func(file, sig []byte, ref string) error {
			t.Helper()
			v, err := NewEmbedVerifier(publicKey)
			if err != nil {
				t.Fatalf("NewEmbedVerifier: %v", err)
			}
			return v.Verify
		},
	},
	{
		name: "release",
		ref:  "umono@v0.11.0",
		newVerify: func(t *testing.T, publicKey string) func(file, sig []byte, ref string) error {
			t.Helper()
			v, err := NewReleaseVerifier(publicKey)
			if err != nil {
				t.Fatalf("NewReleaseVerifier: %v", err)
			}
			return v.Verify
		},
	},
}

// signedFile returns the bytes of the file of the kind that the tests sign.
func signedFile(kind string) []byte {
	switch kind {
	case "contract":
		return []byte("name = \"umono/page\"\nversion = \"0.1\"\n")
	case "embed":
		return []byte("name = \"umono/youtube\"\nversion = \"1.0\"\n")
	default:
		return []byte("e3b0c442  umono\n")
	}
}

// otherRefs returns another reference of the kind and a changed reference of
// the kind.
func otherRefs(kind string) (other, changed string) {
	switch kind {
	case "contract":
		return "umono/blog@v0.1", "umono/page@v0.2"
	case "embed":
		return "umono/vimeo@v2.0", "umono/youtube@v1.1"
	default:
		return "umono@v0.12.0", "umono@v0.11.1"
	}
}

func TestVerifyAccepts(t *testing.T) {
	for _, k := range kinds {
		t.Run(k.name, func(t *testing.T) {
			keyID, pub, priv := newTestKey(t)
			verify := k.newVerify(t, publicKeyString(keyID, pub))
			file := signedFile(k.name)
			sig := signFile("ED", keyID, priv, file, k.name+" "+k.ref)

			for _, tc := range []struct {
				name string
				sig  string
			}{
				{"with trailing newline", sig},
				{"without trailing newline", strings.TrimSuffix(sig, "\n")},
			} {
				t.Run(tc.name, func(t *testing.T) {
					if err := verify(file, []byte(tc.sig), k.ref); err != nil {
						t.Fatalf("verify: %v", err)
					}
				})
			}
		})
	}
}

func TestVerifyRejects(t *testing.T) {
	for _, k := range kinds {
		t.Run(k.name, func(t *testing.T) {
			keyID, pub, priv := newTestKey(t)
			verify := k.newVerify(t, publicKeyString(keyID, pub))
			file := signedFile(k.name)
			trusted := k.name + " " + k.ref
			valid := signFile("ED", keyID, priv, file, trusted)

			mutate := func(fn func([]string) []string) string {
				lines := append([]string(nil), sigLines(valid)...)
				return sigFile(fn(lines))
			}

			// another key pair that carries the same key id
			_, otherPriv, err := ed25519.GenerateKey(nil)
			if err != nil {
				t.Fatalf("ed25519.GenerateKey: %v", err)
			}

			// a key id that differs from the one of the verifying key
			var otherKeyID [8]byte
			copy(otherKeyID[:], keyID[:])
			otherKeyID[0] = 0xff

			// a file that changed after it was signed
			changed := append(append([]byte(nil), file...), 'x')

			other, changedRef := otherRefs(k.name)

			tests := []struct {
				name string
				sig  string
				file []byte
				want string
			}{
				{
					name: "three lines",
					sig:  mutate(func(l []string) []string { return l[:3] }),
					want: "must have 4 lines",
				},
				{
					name: "five lines",
					sig:  mutate(func(l []string) []string { return append(l, "extra") }),
					want: "must have 4 lines",
				},
				{
					name: "line 1 is not an untrusted comment",
					sig: mutate(func(l []string) []string {
						l[0] = "untrusted-comment: test"
						return l
					}),
					want: "line 1 must start",
				},
				{
					name: "line 3 is not a trusted comment",
					sig: mutate(func(l []string) []string {
						l[2] = "trusted-comment: " + trusted
						return l
					}),
					want: "line 3 must start",
				},
				{
					name: "line 2 is not base64",
					sig: mutate(func(l []string) []string {
						l[1] = "!!!not base64!!!"
						return l
					}),
					want: "line 2: invalid base64",
				},
				{
					name: "line 2 decodes to 73 bytes",
					sig: mutate(func(l []string) []string {
						l[1] = base64.StdEncoding.EncodeToString(make([]byte, 73))
						return l
					}),
					want: "line 2: must be 74 bytes",
				},
				{
					name: "algorithm is Ed",
					sig:  signFile("Ed", keyID, priv, file, trusted),
					want: "algorithm must be ED",
				},
				{
					name: "key id differs from the verifying key",
					sig:  signFile("ED", otherKeyID, priv, file, trusted),
					want: "key id does not match",
				},
				{
					name: "file changed after signing",
					sig:  valid,
					file: changed,
					want: "signature does not match the file",
				},
				{
					name: "signed by another key pair with the same key id",
					sig:  signFile("ED", keyID, otherPriv, file, trusted),
					want: "signature does not match the file",
				},
				{
					name: "line 4 is not base64",
					sig: mutate(func(l []string) []string {
						l[3] = "!!!not base64!!!"
						return l
					}),
					want: "line 4: invalid base64",
				},
				{
					name: "line 4 decodes to 63 bytes",
					sig: mutate(func(l []string) []string {
						l[3] = base64.StdEncoding.EncodeToString(make([]byte, 63))
						return l
					}),
					want: "line 4: must be 64 bytes",
				},
				{
					name: "trusted comment edited after signing",
					sig: mutate(func(l []string) []string {
						l[2] = "trusted comment: " + k.name + " " + changedRef
						return l
					}),
					want: "global signature does not match",
				},
				{
					name: "trusted comment names another package",
					sig:  signFile("ED", keyID, priv, file, k.name+" "+other),
					want: "trusted comment must be",
				},
				{
					name: "trusted comment has two spaces",
					sig:  signFile("ED", keyID, priv, file, k.name+"  "+k.ref),
					want: "trusted comment must be",
				},
			}

			for _, tc := range tests {
				t.Run(tc.name, func(t *testing.T) {
					f := tc.file
					if f == nil {
						f = file
					}
					err := verify(f, []byte(tc.sig), k.ref)
					if err == nil {
						t.Fatal("verify: no error")
					}
					if !errors.Is(err, ErrSignature) {
						t.Fatalf("verify: %v, want ErrSignature", err)
					}
					if !strings.HasPrefix(err.Error(), k.name+" signature: ") {
						t.Fatalf("verify: %v, want error starting with %q", err, k.name+" signature: ")
					}
					if !strings.Contains(err.Error(), tc.want) {
						t.Fatalf("verify: %v, want error containing %q", err, tc.want)
					}
				})
			}
		})
	}
}

func TestVerifyWithoutKey(t *testing.T) {
	verifiers := []struct {
		name   string
		verify func(file, sig []byte, ref string) error
	}{
		{"nil contract verifier", (*ContractVerifier)(nil).Verify},
		{"zero contract verifier", (&ContractVerifier{}).Verify},
		{"nil embed verifier", (*EmbedVerifier)(nil).Verify},
		{"zero embed verifier", (&EmbedVerifier{}).Verify},
		{"nil release verifier", (*ReleaseVerifier)(nil).Verify},
		{"zero release verifier", (&ReleaseVerifier{}).Verify},
	}

	for _, tc := range verifiers {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.verify([]byte("file"), []byte("sig"), "umono/page@v0.1")
			if err == nil {
				t.Fatal("verify: no error")
			}
			if !errors.Is(err, ErrSignature) {
				t.Fatalf("verify: %v, want ErrSignature", err)
			}
			if !strings.Contains(err.Error(), "verifier has no public key") {
				t.Fatalf("verify: %v, want error containing %q", err, "verifier has no public key")
			}
		})
	}
}

func TestNewVerifierRejectsInvalidKey(t *testing.T) {
	if _, err := NewContractVerifier("!!!"); err == nil {
		t.Fatal("NewContractVerifier: no error")
	}
	if _, err := NewEmbedVerifier("!!!"); err == nil {
		t.Fatal("NewEmbedVerifier: no error")
	}
	if _, err := NewReleaseVerifier("!!!"); err == nil {
		t.Fatal("NewReleaseVerifier: no error")
	}
}
