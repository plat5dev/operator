// Package signing implements Plat5's X-Plat5-Signature v2 Ed25519 request
// signing and verification protocol with plane separation (customer vs operator),
// authority binding, and RFC 9530 SHA-256 Content-Digest body binding (S-2).
// Wire-identical to plat5/internal/svc/signing and plat5/services/gateway.
package signing

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	HeaderName          = "X-Plat5-Signature"
	ContentDigestHeader = "Content-Digest"
	Version             = "v2"

	PlaneCustomer = "customer"
	PlaneOperator = "operator"

	DefaultMaxSkew    = 60 * time.Second
	MaxDigestBodySize = 64 << 10 // 64 KiB non-streaming body digest cap
	EmptyBodyDigest   = "sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:"
)

var (
	ErrMissingSignature  = errors.New("missing X-Plat5-Signature header")
	ErrInvalidSignature  = errors.New("invalid X-Plat5-Signature")
	ErrUnknownKey        = errors.New("unknown signing key or wrong plane")
	ErrExpiredSignature  = errors.New("signature timestamp outside allowed skew")
	ErrAuthorityMismatch = errors.New("request authority not allowed")
	ErrDigestMismatch    = errors.New("Content-Digest mismatch")
	ErrMissingDigest     = errors.New("missing Content-Digest for body within digest cap")
)

// ContentDigest computes the RFC 9530 SHA-256 Content-Digest header value for body.
func ContentDigest(body []byte) string {
	sum := sha256.Sum256(body)
	return "sha-256=:" + base64.StdEncoding.EncodeToString(sum[:]) + ":"
}

// DefaultKID derives the deterministic 16-char lowercase hex kid from an Ed25519 public key.
func DefaultKID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

// ValidateKID checks that kid is 1..64 ASCII chars of [A-Za-z0-9._-].
func ValidateKID(kid string) error {
	if len(kid) == 0 || len(kid) > 64 {
		return errors.New("must be 1 to 64 characters")
	}
	for i := 0; i < len(kid); i++ {
		b := kid[i]
		ok := (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') ||
			b == '.' || b == '_' || b == '-'
		if !ok {
			return errors.New("may contain only ASCII letters, digits, '.', '_' and '-'")
		}
	}
	return nil
}

// ValidatePlane reports whether plane is "customer" or "operator".
func ValidatePlane(plane string) error {
	if plane != PlaneCustomer && plane != PlaneOperator {
		return fmt.Errorf("plane must be %q or %q, got %q", PlaneCustomer, PlaneOperator, plane)
	}
	return nil
}

// ParsePublicKeys parses a comma-separated list of `<kid>=<base64url_pubkey>`
// or bare `<base64url_pubkey>` (deriving DefaultKID) into a key map.
func ParsePublicKeys(raw string) (map[string]ed25519.PublicKey, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	out := map[string]ed25519.PublicKey{}
	for _, item := range strings.Split(raw, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		var kid, b64 string
		if k, v, hasEq := strings.Cut(item, "="); hasEq {
			kid = strings.TrimSpace(k)
			b64 = strings.TrimSpace(v)
			if err := ValidateKID(kid); err != nil {
				return nil, fmt.Errorf("key %q: %w", kid, err)
			}
		} else {
			b64 = item
		}
		rawBytes, err := base64.RawURLEncoding.DecodeString(b64)
		if err != nil {
			return nil, fmt.Errorf("decode public key: %w", err)
		}
		if len(rawBytes) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("public key must decode to %d bytes, got %d", ed25519.PublicKeySize, len(rawBytes))
		}
		pub := ed25519.PublicKey(rawBytes)
		if kid == "" {
			kid = DefaultKID(pub)
		}
		if _, dup := out[kid]; dup {
			return nil, fmt.Errorf("duplicate signing key id %q", kid)
		}
		out[kid] = pub
	}
	return out, nil
}

// CanonicalPayload builds the exact UTF-8 byte sequence signed by X-Plat5-Signature v2:
//
//	v2\n
//	<plane>\n
//	<kid>\n
//	<t>\n
//	<lowercase_authority>\n
//	<UPPERCASE_METHOD>\n
//	<path_and_query>\n
//	<X-Request-ID>\n
//	<Content-Digest>\n
//	<sorted x-plat5-* headers as lowercase-name:value\n>
func CanonicalPayload(
	plane, kid string,
	timestamp int64,
	authority, method, pathAndQuery, requestID, contentDigest string,
	headers http.Header,
) string {
	type pair struct {
		name, value string
	}
	var pairs []pair
	for k, vals := range headers {
		lower := strings.ToLower(k)
		if !strings.HasPrefix(lower, "x-plat5-") || lower == "x-plat5-signature" {
			continue
		}
		for _, v := range vals {
			pairs = append(pairs, pair{name: lower, value: v})
		}
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].name != pairs[j].name {
			return pairs[i].name < pairs[j].name
		}
		return pairs[i].value < pairs[j].value
	})

	var b strings.Builder
	b.Grow(160 + len(pairs)*48)
	b.WriteString(Version)
	b.WriteByte('\n')
	b.WriteString(plane)
	b.WriteByte('\n')
	b.WriteString(kid)
	b.WriteByte('\n')
	b.WriteString(strconv.FormatInt(timestamp, 10))
	b.WriteByte('\n')
	b.WriteString(strings.ToLower(strings.TrimSpace(authority)))
	b.WriteByte('\n')
	b.WriteString(strings.ToUpper(method))
	b.WriteByte('\n')
	b.WriteString(pathAndQuery)
	b.WriteByte('\n')
	b.WriteString(requestID)
	b.WriteByte('\n')
	b.WriteString(contentDigest)
	b.WriteByte('\n')
	for _, p := range pairs {
		b.WriteString(p.name)
		b.WriteByte(':')
		b.WriteString(p.value)
		b.WriteByte('\n')
	}
	return b.String()
}

// Signer produces X-Plat5-Signature v2 headers for a fixed plane and Ed25519 key.
type Signer struct {
	plane string
	kid   string
	priv  ed25519.PrivateKey
}

// NewSignerFromSeed constructs a v2 Signer from a base64url-no-pad 32-byte Ed25519
// seed and optional kid.
func NewSignerFromSeed(plane, seedB64URL, kid string) (*Signer, error) {
	if err := ValidatePlane(plane); err != nil {
		return nil, err
	}
	seed, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(seedB64URL))
	if err != nil {
		return nil, fmt.Errorf("OPERATOR_UPSTREAM_SIGNING_KEY must be base64url without padding: %w", err)
	}
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("OPERATOR_UPSTREAM_SIGNING_KEY must decode to %d bytes, got %d", ed25519.SeedSize, len(seed))
	}
	key := ed25519.NewKeyFromSeed(seed)
	kid = strings.TrimSpace(kid)
	if kid == "" {
		kid = DefaultKID(key.Public().(ed25519.PublicKey))
	} else if err := ValidateKID(kid); err != nil {
		return nil, fmt.Errorf("OPERATOR_UPSTREAM_SIGNING_KEY_ID %w", err)
	}
	return &Signer{plane: plane, kid: kid, priv: key}, nil
}

func (s *Signer) KID() string                  { return s.kid }
func (s *Signer) Plane() string                { return s.plane }
func (s *Signer) PublicKey() ed25519.PublicKey { return s.priv.Public().(ed25519.PublicKey) }

// SignRequest attaches RFC 9530 Content-Digest (for bodies up to MaxDigestBodySize,
// including 0-byte empty bodies) and X-Plat5-Signature v2 to req.
func (s *Signer) SignRequest(req *http.Request, requestID string, body []byte) {
	var digest string
	if len(body) <= MaxDigestBodySize {
		digest = ContentDigest(body)
		req.Header.Set(ContentDigestHeader, digest)
	} else {
		req.Header.Del(ContentDigestHeader)
	}
	authority := req.Host
	if authority == "" && req.URL != nil {
		authority = req.URL.Host
	}
	req.Header.Set(HeaderName, s.SignNow(authority, req.Method, req.URL.RequestURI(), requestID, digest, req.Header))
}

// SignNow produces the X-Plat5-Signature v2 header value using the current UTC wall clock.
func (s *Signer) SignNow(authority, method, pathAndQuery, requestID, contentDigest string, headers http.Header) string {
	return s.Sign(time.Now().UTC().Unix(), authority, method, pathAndQuery, requestID, contentDigest, headers)
}

// Sign produces the X-Plat5-Signature v2 header value for an explicit UTC timestamp.
func (s *Signer) Sign(timestamp int64, authority, method, pathAndQuery, requestID, contentDigest string, headers http.Header) string {
	payload := CanonicalPayload(s.plane, s.kid, timestamp, authority, method, pathAndQuery, requestID, contentDigest, headers)
	sig := ed25519.Sign(s.priv, []byte(payload))
	return fmt.Sprintf("%s,plane=%s,kid=%s,t=%d,sig=%s",
		Version, s.plane, s.kid, timestamp, base64.RawURLEncoding.EncodeToString(sig))
}

// VerifierConfig configures a v2 signature verifier.
type VerifierConfig struct {
	CustomerKeys        map[string]ed25519.PublicKey
	OperatorKeys        map[string]ed25519.PublicKey
	ExpectedAuthorities []string
	MaxSkew             time.Duration
	RequireBodyDigest   bool
	Now                 func() time.Time
}

// Verifier verifies X-Plat5-Signature v2 headers with strict plane isolation.
type Verifier struct {
	customerKeys map[string]ed25519.PublicKey
	operatorKeys map[string]ed25519.PublicKey
	authorities  map[string]bool
	maxSkew      time.Duration
	requireBody  bool
	now          func() time.Time
}

// NewVerifier creates a Verifier from cfg.
func NewVerifier(cfg VerifierConfig) *Verifier {
	maxSkew := cfg.MaxSkew
	if maxSkew <= 0 {
		maxSkew = DefaultMaxSkew
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	auths := make(map[string]bool, len(cfg.ExpectedAuthorities))
	for _, a := range cfg.ExpectedAuthorities {
		if norm := strings.ToLower(strings.TrimSpace(a)); norm != "" {
			auths[norm] = true
		}
	}
	copyRing := func(src map[string]ed25519.PublicKey) map[string]ed25519.PublicKey {
		if len(src) == 0 {
			return nil
		}
		dst := make(map[string]ed25519.PublicKey, len(src))
		for k, v := range src {
			cp := make(ed25519.PublicKey, len(v))
			copy(cp, v)
			dst[k] = cp
		}
		return dst
	}
	return &Verifier{
		customerKeys: copyRing(cfg.CustomerKeys),
		operatorKeys: copyRing(cfg.OperatorKeys),
		authorities:  auths,
		maxSkew:      maxSkew,
		requireBody:  cfg.RequireBodyDigest,
		now:          nowFn,
	}
}

// Enabled reports whether at least one key is configured.
func (v *Verifier) Enabled() bool {
	return v != nil && (len(v.customerKeys) > 0 || len(v.operatorKeys) > 0)
}

// Verified describes an accepted X-Plat5-Signature v2 header.
type Verified struct {
	Plane     string
	KID       string
	Timestamp int64
}

// VerifyHTTP checks an incoming *http.Request and its body bytes.
func (v *Verifier) VerifyHTTP(r *http.Request, body []byte) (*Verified, error) {
	sigVals := r.Header.Values(HeaderName)
	if len(sigVals) == 0 {
		return nil, ErrMissingSignature
	}
	if len(sigVals) > 1 {
		return nil, ErrInvalidSignature
	}
	sigHeader := strings.TrimSpace(sigVals[0])
	if sigHeader == "" {
		return nil, ErrMissingSignature
	}
	reqIDVals := r.Header.Values("X-Request-ID")
	if len(reqIDVals) > 1 {
		return nil, ErrInvalidSignature
	}
	var reqID string
	if len(reqIDVals) == 1 {
		reqID = reqIDVals[0]
	}
	digestVals := r.Header.Values(ContentDigestHeader)
	if len(digestVals) > 1 {
		return nil, ErrInvalidSignature
	}
	var digest string
	if len(digestVals) == 1 {
		digest = strings.TrimSpace(digestVals[0])
	}

	plane, kid, ts, sigBytes, err := parseSignatureHeader(sigHeader)
	if err != nil {
		return nil, err
	}
	var pub ed25519.PublicKey
	switch plane {
	case PlaneCustomer:
		pub = v.customerKeys[kid]
	case PlaneOperator:
		pub = v.operatorKeys[kid]
	default:
		return nil, ErrInvalidSignature
	}
	if len(pub) != ed25519.PublicKeySize {
		return nil, ErrUnknownKey
	}

	nowSec := v.now().UTC().Unix()
	skewSec := int64(v.maxSkew / time.Second)
	diff := nowSec - ts
	if diff < 0 {
		diff = -diff
	}
	if diff > skewSec {
		return nil, ErrExpiredSignature
	}

	auth := strings.ToLower(strings.TrimSpace(r.Host))
	if auth == "" {
		return nil, ErrAuthorityMismatch
	}
	if len(v.authorities) > 0 && !v.authorities[auth] {
		return nil, ErrAuthorityMismatch
	}

	if digest != "" {
		expected := ContentDigest(body)
		if subtle.ConstantTimeCompare([]byte(digest), []byte(expected)) != 1 {
			return nil, ErrDigestMismatch
		}
	} else if v.requireBody && len(body) <= MaxDigestBodySize {
		return nil, ErrMissingDigest
	}

	payload := CanonicalPayload(plane, kid, ts, auth, r.Method, r.URL.RequestURI(), reqID, digest, r.Header)
	if !ed25519.Verify(pub, []byte(payload), sigBytes) {
		return nil, ErrInvalidSignature
	}
	return &Verified{Plane: plane, KID: kid, Timestamp: ts}, nil
}

func parseSignatureHeader(raw string) (plane, kid string, ts int64, sig []byte, err error) {
	parts := strings.Split(strings.TrimSpace(raw), ",")
	if len(parts) != 5 || parts[0] != Version {
		return "", "", 0, nil, ErrInvalidSignature
	}
	seen := map[string]bool{}
	for _, part := range parts[1:] {
		k, val, ok := strings.Cut(part, "=")
		if !ok || seen[k] {
			return "", "", 0, nil, ErrInvalidSignature
		}
		seen[k] = true
		switch k {
		case "plane":
			if ValidatePlane(val) != nil {
				return "", "", 0, nil, ErrInvalidSignature
			}
			plane = val
		case "kid":
			if ValidateKID(val) != nil {
				return "", "", 0, nil, ErrInvalidSignature
			}
			kid = val
		case "t":
			if !isCanonicalPositiveInt(val) {
				return "", "", 0, nil, ErrInvalidSignature
			}
			parsed, perr := strconv.ParseInt(val, 10, 64)
			if perr != nil || parsed <= 0 {
				return "", "", 0, nil, ErrInvalidSignature
			}
			ts = parsed
		case "sig":
			if strings.ContainsAny(val, "\r\n") {
				return "", "", 0, nil, ErrInvalidSignature
			}
			dec, derr := base64.RawURLEncoding.Strict().DecodeString(val)
			if derr != nil || len(dec) != ed25519.SignatureSize {
				return "", "", 0, nil, ErrInvalidSignature
			}
			sig = dec
		default:
			return "", "", 0, nil, ErrInvalidSignature
		}
	}
	if !seen["plane"] || !seen["kid"] || !seen["t"] || !seen["sig"] {
		return "", "", 0, nil, ErrInvalidSignature
	}
	return plane, kid, ts, sig, nil
}

// isCanonicalPositiveInt reports whether s matches [1-9][0-9]* (no leading '+', '-', or '0').
func isCanonicalPositiveInt(s string) bool {
	if len(s) == 0 || s[0] < '1' || s[0] > '9' {
		return false
	}
	for i := 1; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
