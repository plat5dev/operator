package events

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/plat5dev/operator/internal/audit"
	"github.com/plat5dev/operator/internal/httpx"
)

// Limits on what the gateway sends (docs/reference/api/operator-audit.md#event). The gateway truncates or
// cleans before it sends, so a value over a limit is a bug and gets 422.
const (
	maxActorLen      = audit.MaxActorBytes
	maxIDLen         = audit.MaxIDLen
	maxCreatedLen    = audit.MaxCreatedLen
	maxNodes         = audit.MaxNodes
	maxServiceLen    = audit.MaxServiceLen
	maxRouteLen      = audit.MaxRouteLen
	maxPathChars     = audit.MaxPathChars
	maxParams        = audit.MaxParams
	maxParamNameLen  = audit.MaxParamNameLen
	maxParamValueLen = audit.MaxParamValueBytes
	maxIPLen         = audit.MaxIPLen
	maxUserAgentLen  = audit.MaxUserAgentChars
	maxReasonChars   = audit.MaxReasonChars
	maxDetailsBytes  = audit.MaxDetailsBytes
	// An intent is written as the request arrives. Far from now is a bug, and would
	// ask for a partition nobody maintains.
	maxClockSkew = 24 * time.Hour

	defaultListLimit = 50
	maxListLimit     = 100
)

var (
	serviceRe   = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)
	kindRe      = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	paramNameRe = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)
	// An HTTP method is an RFC 9110 token.
	methodRe = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,32}$")
)

// Invalid lists the fields at fault. It is a 422.
type Invalid []string

func (v Invalid) Error() string { return "invalid: " + strings.Join(v, ", ") }

func (v *Invalid) add(path string) { *v = append(*v, path) }

func (v Invalid) err() error {
	if len(v) == 0 {
		return nil
	}
	return v
}

type intentBody struct {
	OccurredAt    *string           `json:"occurred_at"`
	Actor         *actorBody        `json:"actor"`
	ActingAs      *actingAsBody     `json:"acting_as"`
	Reason        *string           `json:"reason"`
	RootID        *string           `json:"root_id"`
	Nodes         *[]nodeBody       `json:"nodes"`
	Service       *string           `json:"service"`
	Method        *string           `json:"method"`
	Route         *string           `json:"route"`
	Params        map[string]string `json:"params"`
	Path          *string           `json:"path"`
	IP            *string           `json:"ip"`
	UserAgent     *string           `json:"user_agent"`
	Outcome       *string           `json:"outcome"`
	Status        *int              `json:"status"`
	ResponseBytes *int64            `json:"response_bytes"`
	Details       json.RawMessage   `json:"details"`
	CreatedID     *string           `json:"created_id"`
}

type actorBody struct {
	Issuer     *string `json:"issuer"`
	OperatorID *string `json:"operator_id"`
	Email      *string `json:"email"`
	ClientID   *string `json:"client_id"`
}

type actingAsBody struct {
	MemberID *string `json:"member_id"`
	Type     *string `json:"type"`
}

type nodeBody struct {
	Kind *string `json:"kind"`
	ID   *string `json:"id"`
}

type outcomeBody struct {
	OccurredAt    *string         `json:"occurred_at"`
	Outcome       *string         `json:"outcome"`
	Status        *int            `json:"status"`
	ResponseBytes *int64          `json:"response_bytes"`
	Details       json.RawMessage `json:"details"`
	CreatedID     *string         `json:"created_id"`
}

// decode unmarshals body into dst. A type error names its field. Unknown fields are
// ignored, so a newer gateway can send more.
func decode(body []byte, dst any) error {
	if err := json.Unmarshal(body, dst); err != nil {
		var typeErr *json.UnmarshalTypeError
		if errors.As(err, &typeErr) && typeErr.Field != "" {
			return Invalid{typeErr.Field}
		}
		return Invalid{"body"}
	}
	return nil
}

// ParseIntent checks an intent body for requestID against now.
func ParseIntent(requestID string, body []byte, now time.Time) (*Intent, error) {
	if !httpx.ValidRequestID(requestID) {
		return nil, Invalid{"request_id"}
	}
	var req intentBody
	if err := decode(body, &req); err != nil {
		return nil, err
	}

	var bad Invalid
	in := &Intent{RequestID: requestID, Params: map[string]string{}}

	switch t, ok := parseTime(req.OccurredAt); {
	case !ok, t.Before(now.Add(-maxClockSkew)), t.After(now.Add(maxClockSkew)):
		bad.add("occurred_at")
	default:
		// The event is to the millisecond, and so is its id.
		in.OccurredAt = t.UTC().Truncate(time.Millisecond)
	}

	if req.Actor == nil {
		bad.add("actor")
	} else {
		in.Actor.Issuer = text(&bad, "actor.issuer", req.Actor.Issuer, maxActorLen)
		in.Actor.OperatorID = text(&bad, "actor.operator_id", req.Actor.OperatorID, maxActorLen)
		in.Actor.Email = optionalText(&bad, "actor.email", req.Actor.Email, maxActorLen)
		in.Actor.ClientID = optionalText(&bad, "actor.client_id", req.Actor.ClientID, maxActorLen)
	}

	if req.Method == nil || !methodRe.MatchString(*req.Method) {
		bad.add("method")
	} else {
		in.Method = *req.Method
	}

	// A matched route names its service and route. An unlisted/unmatched one has path (and optional service).
	switch {
	case req.Route != nil && req.Path == nil:
		if req.Service == nil || len(*req.Service) > maxServiceLen || !serviceRe.MatchString(*req.Service) {
			bad.add("service")
		} else {
			in.Service = req.Service
		}
		if r := *req.Route; r == "" || r[0] != '/' || len(r) > maxRouteLen || !storable(r) {
			bad.add("route")
		} else {
			in.Route = req.Route
		}
	case req.Route == nil && req.Path != nil:
		if req.Service != nil {
			if len(*req.Service) > maxServiceLen || !serviceRe.MatchString(*req.Service) {
				bad.add("service")
			} else {
				in.Service = req.Service
			}
		}
		if p := *req.Path; p == "" || utf8.RuneCountInString(p) > maxPathChars || !storable(p) {
			bad.add("path")
		} else {
			in.Path = req.Path
		}
		if len(req.Params) > 0 {
			bad.add("params")
		}
	default:
		bad.add("route")
		bad.add("path")
	}

	if len(req.Params) > maxParams {
		bad.add("params")
	}
	for name, value := range req.Params {
		if len(name) > maxParamNameLen || !paramNameRe.MatchString(name) ||
			value == "" || len(value) > maxParamValueLen || !storable(value) {
			bad.add("params." + name)
			continue
		}
		in.Params[name] = value
	}

	// The chain, root first. Only a matched route has one, and its root is its head.
	in.Nodes = []Node{}
	switch {
	case req.Nodes == nil, len(*req.Nodes) > maxNodes, len(*req.Nodes) > 0 && req.Route == nil:
		bad.add("nodes")
	default:
		for i, n := range *req.Nodes {
			if n.Kind == nil || !kindRe.MatchString(*n.Kind) || n.ID == nil || *n.ID == "" ||
				len(*n.ID) > maxIDLen || !storable(*n.ID) {
				bad.add("nodes." + strconv.Itoa(i))
				continue
			}
			in.Nodes = append(in.Nodes, Node{Kind: *n.Kind, ID: *n.ID})
		}
	}
	switch {
	case len(in.Nodes) == 0 && req.RootID != nil, len(in.Nodes) > 0 && (req.RootID == nil || *req.RootID != in.Nodes[0].ID):
		bad.add("root_id")
	case len(in.Nodes) > 0:
		in.RootID = req.RootID
	}
	if a := req.ActingAs; a != nil {
		switch {
		case len(in.Nodes) == 0:
			bad.add("acting_as")
		case a.MemberID == nil || *a.MemberID == "" || len(*a.MemberID) > maxIDLen || !storable(*a.MemberID):
			bad.add("acting_as.member_id")
		case a.Type == nil || (*a.Type != "user" && *a.Type != "service_account"):
			bad.add("acting_as.type")
		default:
			in.ActingAs = &ActingAs{MemberID: *a.MemberID, Type: *a.Type}
		}
	}

	in.IP = text(&bad, "ip", req.IP, maxIPLen)
	if req.Reason != nil {
		if *req.Reason == "" || !storable(*req.Reason) || utf8.RuneCountInString(*req.Reason) > maxReasonChars {
			bad.add("reason")
		} else {
			in.Reason = req.Reason
		}
	}
	if req.UserAgent != nil {
		if !storable(*req.UserAgent) || utf8.RuneCountInString(*req.UserAgent) > maxUserAgentLen {
			bad.add("user_agent")
		} else {
			in.UserAgent = req.UserAgent
		}
	}

	if req.Outcome != nil && *req.Outcome != OutcomePending {
		switch *req.Outcome {
		case OutcomeRejected, OutcomeResponded, OutcomeNoResponse:
			in.Outcome = *req.Outcome
		default:
			bad.add("outcome")
		}
		switch {
		case req.Status == nil:
			if in.Outcome == OutcomeResponded {
				bad.add("status")
			}
		case *req.Status < 100 || *req.Status > 599:
			bad.add("status")
		default:
			in.Status = req.Status
		}
		if req.ResponseBytes != nil {
			if *req.ResponseBytes < 0 {
				bad.add("response_bytes")
			} else {
				in.ResponseBytes = req.ResponseBytes
			}
		} else {
			zero := int64(0)
			in.ResponseBytes = &zero
		}
		if !isNull(req.Details) {
			details := bytes.TrimSpace(req.Details)
			if (in.Outcome != OutcomeResponded && in.Outcome != OutcomeRejected) || len(details) > maxDetailsBytes || details[0] != '{' ||
				!json.Valid(details) || bytes.Contains(details, []byte(`\u0000`)) {
				bad.add("details")
			} else {
				in.Details = json.RawMessage(details)
			}
		}
		if req.CreatedID != nil {
			if in.Outcome != OutcomeResponded || !validCreated(*req.CreatedID) {
				bad.add("created_id")
			} else {
				in.CreatedID = req.CreatedID
			}
		}
	} else {
		if req.Status != nil {
			bad.add("status")
		}
		if req.ResponseBytes != nil {
			bad.add("response_bytes")
		}
		if !isNull(req.Details) {
			bad.add("details")
		}
		if req.CreatedID != nil {
			bad.add("created_id")
		}
	}

	if err := bad.err(); err != nil {
		return nil, err
	}
	return in, nil
}

// ParseOutcome checks an outcome body. Pending is not an outcome.
func ParseOutcome(requestID string, body []byte) (*Outcome, error) {
	if !httpx.ValidRequestID(requestID) {
		return nil, Invalid{"request_id"}
	}
	var req outcomeBody
	if err := decode(body, &req); err != nil {
		return nil, err
	}

	var bad Invalid
	out := &Outcome{}
	if req.OccurredAt != nil {
		if t, ok := parseTime(req.OccurredAt); !ok {
			bad.add("occurred_at")
		} else {
			at := t.UTC().Truncate(time.Millisecond)
			out.OccurredAt = &at
		}
	}
	switch {
	case req.Outcome == nil:
		bad.add("outcome")
	case *req.Outcome == OutcomeRejected, *req.Outcome == OutcomeResponded, *req.Outcome == OutcomeNoResponse:
		out.Outcome = *req.Outcome
	default:
		bad.add("outcome")
	}

	switch {
	case req.Status == nil:
		// The client was gone before an answer. A service that answered has a status.
		if out.Outcome == OutcomeResponded {
			bad.add("status")
		}
	case *req.Status < 100 || *req.Status > 599:
		bad.add("status")
	default:
		out.Status = req.Status
	}

	if req.ResponseBytes == nil || *req.ResponseBytes < 0 {
		bad.add("response_bytes")
	} else {
		out.ResponseBytes = *req.ResponseBytes
	}

	if !isNull(req.Details) {
		details := bytes.TrimSpace(req.Details)
		// Details come from the upstream response (responded) or AuthZEN denial (rejected).
		// Postgres cannot store a NUL in jsonb.
		if (out.Outcome != OutcomeResponded && out.Outcome != OutcomeRejected) || len(details) > maxDetailsBytes || details[0] != '{' ||
			!json.Valid(details) || bytes.Contains(details, []byte(`\u0000`)) {
			bad.add("details")
		} else {
			out.Details = json.RawMessage(details)
		}
	}

	if req.CreatedID != nil {
		// Only a response names what it created.
		if out.Outcome != OutcomeResponded || !validCreated(*req.CreatedID) {
			bad.add("created_id")
		} else {
			out.CreatedID = req.CreatedID
		}
	}

	if err := bad.err(); err != nil {
		return nil, err
	}
	return out, nil
}

// validCreated is one id: visible ASCII, one path segment, within the cap.
func validCreated(s string) bool {
	return httpx.ValidSegmentID(s, maxCreatedLen)
}

var listOutcomes = map[string]bool{
	OutcomePending: true, OutcomeRejected: true, OutcomeResponded: true, OutcomeNoResponse: true,
}

// ParseFilter reads the list query. Unknown, repeated, or malformed params are invalid
// (docs/reference/api/operator-audit.md#reading).
func ParseFilter(rawQuery string) (Filter, error) {
	f := Filter{Limit: defaultListLimit}
	q, err := url.ParseQuery(rawQuery)
	if err != nil {
		return Filter{}, Invalid{"query"}
	}
	var bad Invalid
	for key, values := range q {
		if len(values) != 1 {
			bad.add(key)
			continue
		}
		value := strings.TrimSpace(values[0])

		if name, ok := paramFilterName(key); ok {
			if len(name) > maxParamNameLen || !paramNameRe.MatchString(name) ||
				value == "" || len(value) > maxParamValueLen || !storable(value) {
				bad.add(key)
				continue
			}
			if f.Params == nil {
				f.Params = map[string]string{}
			}
			f.Params[name] = value
			continue
		}

		switch key {
		case "limit":
			n, err := strconv.Atoi(value)
			if err != nil || n < 1 {
				bad.add(key)
				continue
			}
			f.Limit = min(n, maxListLimit)
		case "starting_after":
			if !validID(value) {
				bad.add(key)
				continue
			}
			f.StartingAfter = value
		case "operator_id":
			f.OperatorID = text(&bad, key, &value, maxActorLen)
		case "acting_as_member_id":
			f.ActingAsMember = text(&bad, key, &value, maxIDLen)
		case "reason":
			if value == "" || !storable(value) || utf8.RuneCountInString(value) > maxReasonChars {
				bad.add(key)
				continue
			}
			f.Reason = value
		case "node_id":
			f.NodeID = text(&bad, key, &value, maxIDLen)
		case "created_id":
			if !validCreated(value) {
				bad.add(key)
				continue
			}
			f.CreatedID = value
		case "service":
			if !serviceRe.MatchString(value) || len(value) > maxServiceLen {
				bad.add(key)
				continue
			}
			f.Service = value
		case "method":
			if !methodRe.MatchString(value) {
				bad.add(key)
				continue
			}
			f.Method = value
		case "route":
			f.Route = text(&bad, key, &value, maxRouteLen)
		case "outcome":
			if !listOutcomes[value] {
				bad.add(key)
				continue
			}
			f.Outcome = value
		case "status":
			code, err := strconv.Atoi(value)
			if err != nil || code < 100 || code > 599 {
				bad.add(key)
				continue
			}
			f.Status = &code
		case "request_id":
			if !httpx.ValidRequestID(value) {
				bad.add(key)
				continue
			}
			f.RequestID = value
		case "occurred_after", "occurred_before":
			t, err := time.Parse(time.RFC3339Nano, value)
			if err != nil {
				bad.add(key)
				continue
			}
			if key == "occurred_after" {
				f.OccurredAfter = &t
			} else {
				f.OccurredBefore = &t
			}
		default:
			bad.add(key)
		}
	}
	if err := bad.err(); err != nil {
		return Filter{}, err
	}
	return f, nil
}

// paramFilterName is name for a "params[name]" key.
func paramFilterName(key string) (string, bool) {
	if !strings.HasPrefix(key, "params[") || !strings.HasSuffix(key, "]") {
		return "", false
	}
	return key[len("params[") : len(key)-1], true
}

func parseTime(s *string) (time.Time, bool) {
	if s == nil {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, *s)
	return t, err == nil
}

// text is a required string of 1..max bytes that Postgres can store.
func text(bad *Invalid, path string, v *string, max int) string {
	if v == nil || *v == "" || len(*v) > max || !storable(*v) {
		bad.add(path)
		return ""
	}
	return *v
}

// optionalText is text or null.
func optionalText(bad *Invalid, path string, v *string, max int) *string {
	if v == nil {
		return nil
	}
	s := text(bad, path, v, max)
	if s == "" {
		return nil
	}
	return &s
}

// storable is valid UTF-8 with no NUL, which Postgres text refuses.
func storable(s string) bool {
	return utf8.ValidString(s) && !strings.ContainsRune(s, 0)
}

func isNull(raw json.RawMessage) bool {
	t := bytes.TrimSpace(raw)
	return len(t) == 0 || bytes.Equal(t, []byte("null"))
}
