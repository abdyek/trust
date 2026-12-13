package trust

import "fmt"

// ContractVerifier verifies contract signatures. The kind of its errors is
// "contract".
type ContractVerifier struct {
	key publicKey
}

// Contract returns the verifier that checks contract signatures against the
// embedded registry key. Production code uses it.
//
// Contract panics if the embedded public key does not parse; a test guards
// that the embedded keys stay valid.
//
// Verify does not touch the network, the file system or the clock. The caller
// downloads the signature and limits how much of the response it reads.
func Contract() *ContractVerifier {
	key, err := parsePublicKey(registryPublicKey)
	if err != nil {
		panic(fmt.Sprintf("trust: contract: %v", err))
	}
	return &ContractVerifier{key: key}
}

// NewContractVerifier returns a verifier that checks contract signatures
// against publicKey, the second line of a minisign .pub file.
//
// Only tests call NewContractVerifier, with a key pair they generate, because
// the secret keys are in no repository; production code never calls it.
func NewContractVerifier(publicKey string) (*ContractVerifier, error) {
	key, err := parsePublicKey(publicKey)
	if err != nil {
		return nil, err
	}
	return &ContractVerifier{key: key}, nil
}

// Verify verifies sig, the bytes of a .minisig file, against contract, the
// bytes of the signed contract, and ref, the reference the trusted comment
// must name, like "umono/page@v0.1": the trusted comment must be
// "contract umono/page@v0.1".
//
// Verify does not touch the network, the file system or the clock. The caller
// downloads the signature and limits how much of the response it reads.
//
// A nil *ContractVerifier verifies with a zero public key, which verify
// rejects.
func (c *ContractVerifier) Verify(contract, sig []byte, ref string) error {
	v := verifier{kind: "contract"}
	if c != nil {
		v.key = c.key
	}
	return v.verify(contract, sig, ref)
}

// EmbedVerifier verifies embed provider definition signatures. The kind of
// its errors is "embed".
type EmbedVerifier struct {
	key publicKey
}

// Embed returns the verifier that checks embed provider definition
// signatures against the embedded registry key. Production code uses it.
//
// Embed panics if the embedded public key does not parse; a test guards that
// the embedded keys stay valid.
//
// Verify does not touch the network, the file system or the clock. The caller
// downloads the signature and limits how much of the response it reads.
func Embed() *EmbedVerifier {
	key, err := parsePublicKey(registryPublicKey)
	if err != nil {
		panic(fmt.Sprintf("trust: embed: %v", err))
	}
	return &EmbedVerifier{key: key}
}

// NewEmbedVerifier returns a verifier that checks embed provider definition
// signatures against publicKey, the second line of a minisign .pub file.
//
// Only tests call NewEmbedVerifier, with a key pair they generate, because the
// secret keys are in no repository; production code never calls it.
func NewEmbedVerifier(publicKey string) (*EmbedVerifier, error) {
	key, err := parsePublicKey(publicKey)
	if err != nil {
		return nil, err
	}
	return &EmbedVerifier{key: key}, nil
}

// Verify verifies sig, the bytes of a .minisig file, against definition, the
// bytes of the signed embed provider definition, and ref, the reference the
// trusted comment must name, like "umono/youtube@v1.0": the trusted comment
// must be "embed umono/youtube@v1.0".
//
// Verify does not touch the network, the file system or the clock. The caller
// downloads the signature and limits how much of the response it reads.
//
// A nil *EmbedVerifier verifies with a zero public key, which verify rejects.
func (e *EmbedVerifier) Verify(definition, sig []byte, ref string) error {
	v := verifier{kind: "embed"}
	if e != nil {
		v.key = e.key
	}
	return v.verify(definition, sig, ref)
}

// ReleaseVerifier verifies release checksum signatures. The kind of its
// errors is "release".
type ReleaseVerifier struct {
	key publicKey
}

// Release returns the verifier that checks release checksum signatures
// against the embedded release key. Production code uses it.
//
// Release panics if the embedded public key does not parse; a test guards
// that the embedded keys stay valid.
//
// Verify does not touch the network, the file system or the clock. The caller
// downloads the signature and limits how much of the response it reads.
func Release() *ReleaseVerifier {
	key, err := parsePublicKey(releasePublicKey)
	if err != nil {
		panic(fmt.Sprintf("trust: release: %v", err))
	}
	return &ReleaseVerifier{key: key}
}

// NewReleaseVerifier returns a verifier that checks release checksum
// signatures against publicKey, the second line of a minisign .pub file.
//
// Only tests call NewReleaseVerifier, with a key pair they generate, because
// the secret keys are in no repository; production code never calls it.
func NewReleaseVerifier(publicKey string) (*ReleaseVerifier, error) {
	key, err := parsePublicKey(publicKey)
	if err != nil {
		return nil, err
	}
	return &ReleaseVerifier{key: key}, nil
}

// Verify verifies sig, the bytes of a checksums.txt.minisig file, against
// checksums, the bytes of the signed checksums.txt, and ref, the reference
// the trusted comment must name, like "umono@v0.11.0" or "cli@v0.6.0": the
// trusted comment must be "release umono@v0.11.0".
//
// Verify does not touch the network, the file system or the clock. The caller
// downloads the signature and limits how much of the response it reads.
//
// A nil *ReleaseVerifier verifies with a zero public key, which verify
// rejects.
func (r *ReleaseVerifier) Verify(checksums, sig []byte, ref string) error {
	v := verifier{kind: "release"}
	if r != nil {
		v.key = r.key
	}
	return v.verify(checksums, sig, ref)
}
