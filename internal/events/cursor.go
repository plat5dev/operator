package events

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// ErrInvalidCursor reports a malformed opaque export cursor string.
var ErrInvalidCursor = errors.New("invalid cursor")

// Cursor is an opaque Postgres 17 commit-visibility cursor combining the DB
// timeline ID, transaction ID (xid8), and sequence number (`<timeline>:<xid8>:<seq>`).
// Wire-identical to plat5/internal/svc/feedhead.Cursor (O4-1, P4-1, B-2).
type Cursor struct {
	Timeline string
	Xid      uint64
	Seq      int64
}

// IsZero reports whether the cursor represents "before the first event".
func (c Cursor) IsZero() bool {
	return c.Timeline == "" && c.Xid == 0 && c.Seq == 0
}

// String formats c as "<timeline>:<xid8>:<seq>" (or "" when zero).
func (c Cursor) String() string {
	if c.IsZero() {
		return ""
	}
	return fmt.Sprintf("%s:%d:%d", c.Timeline, c.Xid, c.Seq)
}

// ParseCursor strictly decodes "<timeline>:<xid8>:<seq>".
func ParseCursor(raw string) (Cursor, error) {
	if raw == "" {
		return Cursor{}, ErrInvalidCursor
	}
	parts := strings.Split(raw, ":")
	if len(parts) != 3 {
		return Cursor{}, fmt.Errorf("%w: expected <timeline>:<xid8>:<seq>", ErrInvalidCursor)
	}
	tl := parts[0]
	if !validTimeline(tl) {
		return Cursor{}, fmt.Errorf("%w: invalid timeline segment", ErrInvalidCursor)
	}
	xid, err := strconv.ParseUint(parts[1], 10, 64)
	if err != nil {
		return Cursor{}, fmt.Errorf("%w: invalid xid8", ErrInvalidCursor)
	}
	seq, err := strconv.ParseInt(parts[2], 10, 64)
	if err != nil || seq < 0 {
		return Cursor{}, fmt.Errorf("%w: invalid seq", ErrInvalidCursor)
	}
	return Cursor{Timeline: tl, Xid: xid, Seq: seq}, nil
}

func validTimeline(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		ok := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '-' || b == '_'
		if !ok {
			return false
		}
	}
	return true
}

// Compare compares two cursors on the same timeline (-1, 0, +1).
// Callers must compare c.Timeline == other.Timeline first for PITR fork detection.
func (c Cursor) Compare(other Cursor) int {
	if c.Xid != other.Xid {
		if c.Xid < other.Xid {
			return -1
		}
		return 1
	}
	if c.Seq != other.Seq {
		if c.Seq < other.Seq {
			return -1
		}
		return 1
	}
	return 0
}

// ExportStatus captures the current visible export head and retention pruning
// watermark in one consistent Postgres snapshot (O4-1, B-2).
type ExportStatus struct {
	Head          Cursor
	PrunedCursor  Cursor
	PrunedThrough *time.Time
}

// ExportPageResult holds the export status and one page of universally visible
// finalized events read from a single REPEATABLE READ READ ONLY snapshot so
// concurrent pruning cannot race between status checks and event reads.
type ExportPageResult struct {
	Status  ExportStatus
	Events  []*Event
	HasMore bool
}
