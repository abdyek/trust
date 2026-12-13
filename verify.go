package trust

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/blake2b"
)

// ErrSignature is the error every error of a Verify method wraps.
var ErrSignature = errors.New("signature")

// verifier verifies minisign signatures over files of one kind. The kind is
// the first word of the trusted comment: "contract", "embed" or "release".
type verifier struct {
	kind string
	key  publicKey
}

// verify verifies sig, the bytes of a .minisig file, against file, the bytes
// of the signed file, and ref, the reference the trusted comment must name. It
// does not touch the network, the file system or the clock.
func (v verifier) verify(file, sig []byte, ref string) error {
	if len(v.key.key) != ed25519.PublicKeySize {
		return fmt.Errorf("%s %w: verifier has no public key", v.kind, ErrSignature)
	}

	lines := strings.Split(strings.TrimSuffix(string(sig), "\n"), "\n")
	if len(lines) != 4 {
		return fmt.Errorf("%s %w: must have 4 lines, has %d", v.kind, ErrSignature, len(lines))
	}
	if !strings.HasPrefix(lines[0], "untrusted comment: ") {
		return fmt.Errorf("%s %w: line 1 must start with %q", v.kind, ErrSignature, "untrusted comment: ")
	}
	if !strings.HasPrefix(lines[2], "trusted comment: ") {
		return fmt.Errorf("%s %w: line 3 must start with %q", v.kind, ErrSignature, "trusted comment: ")
	}
	trusted := strings.TrimPrefix(lines[2], "trusted comment: ")

	raw, err := base64.StdEncoding.DecodeString(lines[1])
	if err != nil {
		return fmt.Errorf("%s %w: line 2: invalid base64: %v", v.kind, ErrSignature, err)
	}
	if len(raw) != 74 {
		return fmt.Errorf("%s %w: line 2: must be 74 bytes, is %d", v.kind, ErrSignature, len(raw))
	}
	if string(raw[0:2]) != "ED" {
		return fmt.Errorf("%s %w: line 2: algorithm must be ED, is %q", v.kind, ErrSignature, raw[0:2])
	}
	if !bytes.Equal(raw[2:10], v.key.id[:]) {
		return fmt.Errorf("%s %w: line 2: key id does not match the public key", v.kind, ErrSignature)
	}
	signature := raw[10:74]
	hash := blake2b.Sum512(file)
	if !ed25519.Verify(v.key.key, hash[:], signature) {
		return fmt.Errorf("%s %w: line 2: signature does not match the file", v.kind, ErrSignature)
	}

	global, err := base64.StdEncoding.DecodeString(lines[3])
	if err != nil {
		return fmt.Errorf("%s %w: line 4: invalid base64: %v", v.kind, ErrSignature, err)
	}
	if len(global) != 64 {
		return fmt.Errorf("%s %w: line 4: must be 64 bytes, is %d", v.kind, ErrSignature, len(global))
	}
	message := make([]byte, 0, len(signature)+len(trusted))
	message = append(message, signature...)
	message = append(message, trusted...)
	if !ed25519.Verify(v.key.key, message, global) {
		return fmt.Errorf("%s %w: line 4: global signature does not match", v.kind, ErrSignature)
	}

	if trusted != v.kind+" "+ref {
		return fmt.Errorf("%s %w: trusted comment must be %q", v.kind, ErrSignature, v.kind+" "+ref)
	}
	return nil
}
