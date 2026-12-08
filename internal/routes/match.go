package routes

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/plat5dev/operator/internal/audit"
)

// Route is a single compiled route template (for route matching, normalization, and node extraction).
type Route struct {
	Path        string   `yaml:"path"`
	Methods     []string `yaml:"methods"`
	Node        string   `yaml:"node"`
	Permissions []string `yaml:"-"`

	segments   []segment
	paramCount int
	verbs      map[string]bool
}

type segment struct {
	literal string
	param   string
}

var (
	paramRe  = regexp.MustCompile(`^\{([a-z][a-z0-9_]*)\}$`)
	dottedRe = regexp.MustCompile(`^\{[^{}]*\.[^{}]*\}$`)
	allowed  = map[string]bool{"GET": true, "HEAD": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true}
)

func (r *Route) compile() error {
	if !strings.HasPrefix(r.Path, "/") || r.Path == "/" {
		return errors.New("path must start with / and have a segment")
	}
	if len(r.Path) > audit.MaxRouteLen {
		return fmt.Errorf("path exceeds %d bytes", audit.MaxRouteLen)
	}
	r.segments = nil
	r.paramCount = 0
	seen := map[string]bool{}
	for _, s := range strings.Split(r.Path[1:], "/") {
		if dottedRe.MatchString(s) {
			return fmt.Errorf("parameter %s has a dot: params are bare", s)
		}
		if m := paramRe.FindStringSubmatch(s); m != nil {
			if len(m[1]) > audit.MaxParamNameLen {
				return fmt.Errorf("parameter %s exceeds %d bytes", m[1], audit.MaxParamNameLen)
			}
			if seen[m[1]] {
				return fmt.Errorf("parameter %s repeated", m[1])
			}
			seen[m[1]] = true
			r.paramCount++
			if r.paramCount > audit.MaxParams {
				return fmt.Errorf("more than %d path parameters", audit.MaxParams)
			}
			r.segments = append(r.segments, segment{param: m[1]})
			continue
		}
		if s == "" || s == "." || s == ".." || strings.ContainsAny(s, "{}%\\?#;") {
			return fmt.Errorf("bad segment %q", s)
		}
		for i := 0; i < len(s); i++ {
			if s[i] < 0x21 || s[i] > 0x7e {
				return fmt.Errorf("bad segment %q", s)
			}
		}
		r.segments = append(r.segments, segment{literal: s})
	}

	if r.Node != "" && !seen[r.Node] {
		return fmt.Errorf("node %q is not a path parameter", r.Node)
	}

	if len(r.Methods) == 0 {
		return errors.New("methods: missing")
	}
	r.verbs = map[string]bool{}
	for _, verb := range r.Methods {
		if !allowed[verb] {
			return fmt.Errorf("method %q not allowed", verb)
		}
		if r.verbs[verb] {
			return fmt.Errorf("method %s repeated", verb)
		}
		r.verbs[verb] = true
	}
	return nil
}

// validateAndSortRoutes rejects ambiguous overlapping routes (identical masks or
// incomparable crossed literal/param patterns on a shared method) and sorts routes
// deterministically with literal segments strictly before parameterized segments.
func validateAndSortRoutes(list []*Route) error {
	for i, a := range list {
		for _, b := range list[i+1:] {
			if ambiguousOverlap(a, b) {
				return fmt.Errorf("routes %s and %s have an ambiguous overlap", a.Path, b.Path)
			}
		}
	}
	sortRoutesBySpecificity(list)
	return nil
}

// ambiguousOverlap reports whether two routes share a method and can match the same
// request without one being strictly more specific than the other (e.g. same
// literal/param positions like /a/{x} vs /a/{y}, or crossed /a/{x}/b vs /a/foo/{y}).
// Strictly nested specificity (like /members/lookup vs /members/{member_id}) is allowed
// and deterministically ordered literal-before-param by sortRoutesBySpecificity.
func ambiguousOverlap(a, b *Route) bool {
	if len(a.segments) != len(b.segments) {
		return false
	}
	shared := false
	for m := range a.verbs {
		if b.verbs[m] {
			shared = true
			break
		}
	}
	if !shared {
		return false
	}
	aHasLiteral := false
	bHasLiteral := false
	for i, s := range a.segments {
		t := b.segments[i]
		sLit := s.param == ""
		tLit := t.param == ""
		switch {
		case sLit && tLit:
			if s.literal != t.literal {
				return false
			}
		case sLit && !tLit:
			aHasLiteral = true
		case !sLit && tLit:
			bHasLiteral = true
		}
	}
	// If neither has a literal over the other's param (same mask), OR both do (crossed),
	// the routes are ambiguously overlapping.
	return aHasLiteral == bHasLiteral
}

func sortRoutesBySpecificity(list []*Route) {
	sort.SliceStable(list, func(i, j int) bool {
		a, b := list[i], list[j]
		// Fewer params (more literal segments) first.
		aLits := len(a.segments) - a.paramCount
		bLits := len(b.segments) - b.paramCount
		if aLits != bLits {
			return aLits > bLits
		}
		// Compare segment-by-segment: literal strictly before param.
		n := min(len(a.segments), len(b.segments))
		for k := 0; k < n; k++ {
			aLit := a.segments[k].param == ""
			bLit := b.segments[k].param == ""
			if aLit != bLit {
				return aLit
			}
			if aLit && a.segments[k].literal != b.segments[k].literal {
				return a.segments[k].literal < b.segments[k].literal
			}
		}
		if len(a.segments) != len(b.segments) {
			return len(a.segments) < len(b.segments)
		}
		return a.Path < b.Path
	})
}

func (r *Route) match(method string, segs []string) (map[string]string, bool) {
	if len(r.segments) != len(segs) || !r.verbs[method] {
		return nil, false
	}
	for i, s := range r.segments {
		if s.param == "" && s.literal != segs[i] {
			return nil, false
		}
	}
	params := make(map[string]string, r.paramCount)
	for i, s := range r.segments {
		if s.param != "" {
			params[s.param] = segs[i]
		}
	}
	return params, true
}

// ErrBadPath is a path this gateway could read differently from the service.
var ErrBadPath = errors.New("bad path")

// Segments splits an escaped request path into decoded segments. "/" has none.
// Unified segment hygiene matching plat5/services/gateway: rejects empty segments,
// dot segments ('.' / '..'), raw/encoded slashes ('/', '\', %2f, %5c), encoded query/
// fragment/matrix delimiters (%3f, %23, %3b), double-encoding (%25), raw or percent-
// encoded control bytes (0x00..0x1f, 0x7f), and malformed percent escapes.
func Segments(escaped string) ([]string, error) {
	if !strings.HasPrefix(escaped, "/") {
		return nil, ErrBadPath
	}
	if escaped == "/" {
		return nil, nil
	}
	parts := strings.Split(escaped[1:], "/")
	out := make([]string, len(parts))
	for i, s := range parts {
		if s == "" {
			return nil, ErrBadPath
		}
		if err := validateEscapedSegment(s); err != nil {
			return nil, err
		}
		d, err := url.PathUnescape(s)
		if err != nil || d == "." || d == ".." || d == "" {
			return nil, ErrBadPath
		}
		for j := 0; j < len(d); j++ {
			b := d[j]
			if b < 0x20 || b == 0x7f || b == '/' || b == '\\' || b == '?' || b == '#' || b == ';' {
				return nil, ErrBadPath
			}
		}
		out[i] = d
	}
	return out, nil
}

// CanonicalPath reconstructs an escaped URL path canonically from validated
// decoded path segments by joining "/" + url.PathEscape(seg) per segment (or
// "/" when empty). RFC 3986 unreserved characters (such as ASCII letters and
// digits, e.g. %61 -> 'a') are emitted unencoded so AuthZEN, audit, and
// upstream forwarding all observe the identical canonical path.
func CanonicalPath(segs []string) string {
	if len(segs) == 0 {
		return "/"
	}
	var b strings.Builder
	for _, seg := range segs {
		b.WriteByte('/')
		b.WriteString(url.PathEscape(seg))
	}
	return b.String()
}

func validateEscapedSegment(s string) error {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c == 0x7f || c == '\\' || c == '?' || c == '#' || c == ';' {
			return ErrBadPath
		}
		if c != '%' {
			continue
		}
		if i+2 >= len(s) {
			return ErrBadPath
		}
		v, err := strconv.ParseUint(s[i+1:i+3], 16, 8)
		if err != nil {
			return ErrBadPath
		}
		b := byte(v)
		// Reject encoded control chars, '/', '\', '?', '#', ';', and '%' (double-encoding).
		if b < 0x20 || b == 0x7f || b == '/' || b == '\\' || b == '?' || b == '#' || b == ';' || b == '%' {
			return ErrBadPath
		}
		i += 2
	}
	return nil
}
