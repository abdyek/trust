// Package trust holds the public keys Umono trusts and verifies minisign
// signatures with them. It does not sign.
//
// The registry key signs contracts and embed provider definitions. The
// release key signs the checksums.txt of Umono and CLI releases.
//
// Every kind of signed file has its own verifier: Contract, Embed and
// Release. Each checks that the trusted comment is the kind followed by the
// reference, so a signature of one kind or one reference cannot be served
// for another.
//
// Only signatures in the ED format (BLAKE2b-512 of the file) are accepted.
// The package does not touch the network, the file system or the clock.
//
// Every error of a Verify method wraps ErrSignature.
package trust
