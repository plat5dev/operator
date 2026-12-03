package gateway

import (
	"net/http"

	"github.com/plat5dev/operator/internal/signing"
)

const (
	SignatureHeader     = signing.HeaderName
	ContentDigestHeader = signing.ContentDigestHeader
)

// Signer signs outgoing upstream requests with Ed25519 using Plat5's v2
// X-Plat5-Signature format (plane=operator, authority + Content-Digest binding).
type Signer = signing.Signer

// NewSignerFromSeed constructs an operator-plane v2 Signer from a base64url-no-pad
// 32-byte Ed25519 seed and optional kid.
func NewSignerFromSeed(seedB64URL, kid string) (*Signer, error) {
	return signing.NewSignerFromSeed(signing.PlaneOperator, seedB64URL, kid)
}

// CanonicalPayload builds the v2 canonical string for plane=operator.
func CanonicalPayload(kid string, timestamp int64, authority, method, pathAndQuery, requestID, contentDigest string, headers http.Header) string {
	return signing.CanonicalPayload(signing.PlaneOperator, kid, timestamp, authority, method, pathAndQuery, requestID, contentDigest, headers)
}

// ContentDigest computes RFC 9530 SHA-256 Content-Digest for body.
func ContentDigest(body []byte) string {
	return signing.ContentDigest(body)
}

// ValidateKID checks that kid is 1..64 bytes of [A-Za-z0-9._-].
func ValidateKID(kid string) error {
	return signing.ValidateKID(kid)
}
