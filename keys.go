package trust

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
)

// registryPublicKey is the second line of umono-registry.pub, the minisign
// public key that signs contracts and embed provider definitions.
const registryPublicKey = "RWTjZ6naNfiT/6JEdZFEcmm1K2n/xSsuLy9zcIaZ37Rxo2XVh1R3vs1d"

// releasePublicKey is the second line of umono-release.pub, the minisign
// public key that signs the checksums.txt of Umono and CLI releases.
const releasePublicKey = "RWQGgUIoBpKgXX7FU6J2RYfPLy/XUVkGmiyh72idNzgDklCdteg1Wv8w"

// publicKey is a minisign public key: the key id and the Ed25519 public key.
type publicKey struct {
	id  [8]byte
	key ed25519.PublicKey
}

// parsePublicKey decodes s, the base64 of the 42 bytes of a minisign public
// key: the algorithm "Ed", the key id and the Ed25519 public key.
func parsePublicKey(s string) (publicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return publicKey{}, fmt.Errorf("public key: invalid base64: %w", err)
	}
	if len(raw) != 42 {
		return publicKey{}, fmt.Errorf("public key: must be 42 bytes, is %d", len(raw))
	}
	if string(raw[0:2]) != "Ed" {
		return publicKey{}, fmt.Errorf("public key: algorithm must be Ed, is %q", raw[0:2])
	}
	key := publicKey{}
	copy(key.id[:], raw[2:10])
	key.key = ed25519.PublicKey(raw[10:42])
	return key, nil
}
