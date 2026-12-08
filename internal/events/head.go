package events

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

// LongPollWait is how long GET /internal/events waits for a newly finalized
// event before answering 204.
const LongPollWait = 25 * time.Second

// PollInterval is how often each operator-audit process reads the visible export
// head when no local commit wakeup occurs.
const PollInterval = time.Second

// Head tracks the newest universally visible export cursor observed by this process
// and wakes long-polling readers safely across commits, DB resets, and PITR timeline
// forks (O4-1, P4-1, B-2).
type Head struct {
	mu           sync.Mutex
	cur          Cursor
	gen          uint64        // bumped on timeline fork or backward reset
	advanceEpoch uint64        // bumped whenever cur initializes or advances forward on the same timeline
	changed      chan struct{} // closed when cur changes
	stopped      chan struct{} // closed when Follow returns or Close is called
	stopOnce     sync.Once
	wake         chan struct{}
}

func NewHead() *Head {
	return &Head{
		changed: make(chan struct{}),
		stopped: make(chan struct{}),
		wake:    make(chan struct{}, 1),
	}
}

// Current returns the latest visible cursor observed by this Head.
func (h *Head) Current() Cursor {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.cur
}

// Epoch returns the current advance epoch. Callers performing an ExportStatus
// read capture Epoch before the read and pass it to Sync so a concurrent
// Advance is not mistaken for a DB reset.
func (h *Head) Epoch() uint64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.advanceEpoch
}

// Notify coalesces an immediate wakeup for Follow after a local finalized commit.
func (h *Head) Notify() {
	select {
	case h.wake <- struct{}{}:
	default:
	}
}

// Advance moves the head forward on the same timeline (or initializes from zero)
// and wakes waiting readers. Never moves backward or switches a non-empty timeline.
func (h *Head) Advance(next Cursor) {
	if next.IsZero() {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.cur.IsZero() {
		h.cur = next
		h.advanceEpoch++
		h.broadcastLocked()
		return
	}
	if next.Timeline != h.cur.Timeline {
		return
	}
	if next.Compare(h.cur) > 0 {
		h.cur = next
		h.advanceEpoch++
		h.broadcastLocked()
	}
}

// Sync updates the head from a fresh store read taken after capturing readEpoch.
// Moving downward or switching timeline bumps gen so waiters wake immediately to
// observe CURSOR_AHEAD, unless a concurrent Advance or forward Sync raced ahead
// on the same timeline.
func (h *Head) Sync(next Cursor, readEpoch uint64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.advanceEpoch != readEpoch && !h.cur.IsZero() && next.Timeline == h.cur.Timeline && next.Compare(h.cur) < 0 {
		return
	}
	if next == h.cur {
		return
	}
	initializedOrAdvanced := h.cur.IsZero() || (next.Timeline == h.cur.Timeline && next.Compare(h.cur) > 0)
	timelineChanged := !h.cur.IsZero() && next.Timeline != h.cur.Timeline
	movedBackward := !h.cur.IsZero() && next.Timeline == h.cur.Timeline && next.Compare(h.cur) < 0
	if initializedOrAdvanced {
		h.advanceEpoch++
	}
	if timelineChanged || movedBackward {
		h.gen++
	}
	h.cur = next
	h.broadcastLocked()
}

func (h *Head) broadcastLocked() {
	close(h.changed)
	h.changed = make(chan struct{})
}

// Close releases all waiting long-poll readers immediately during shutdown.
func (h *Head) Close() {
	h.stopOnce.Do(func() {
		close(h.stopped)
	})
}

// WaitPast blocks until the head advances past after, resets/switches timeline,
// ctx ends, or Head stops. Returns true if the caller should re-read the feed.
func (h *Head) WaitPast(ctx context.Context, after Cursor) bool {
	h.mu.Lock()
	startGen := h.gen
	h.mu.Unlock()
	for {
		if ctx.Err() != nil {
			return false
		}
		select {
		case <-h.stopped:
			return false
		default:
		}
		h.mu.Lock()
		cur, gen, changed := h.cur, h.gen, h.changed
		h.mu.Unlock()
		if shouldWake(cur, after, gen, startGen) {
			return true
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return false
		case <-h.stopped:
			return false
		}
	}
}

func shouldWake(cur, after Cursor, gen, startGen uint64) bool {
	if gen != startGen {
		return true
	}
	if cur.IsZero() {
		return false
	}
	if after.IsZero() {
		return cur.Xid > 0 || cur.Seq > 0
	}
	if cur.Timeline != after.Timeline {
		return true
	}
	cmp := cur.Compare(after)
	return cmp > 0 || cmp < 0
}

// Follow reads the export head every interval (and immediately on Notify) until ctx ends.
// When it returns, waiting readers stop waiting so shutdown isn't held up by long-polls.
func (h *Head) Follow(ctx context.Context, read func(context.Context) (Cursor, error), interval time.Duration, log *slog.Logger) {
	defer h.Close()
	if interval <= 0 {
		interval = PollInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		epoch := h.Epoch()
		if cur, err := read(ctx); err == nil {
			h.Sync(cur, epoch)
		} else if ctx.Err() == nil && log != nil {
			log.Warn("audit export head poll failed", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-h.wake:
		case <-ticker.C:
		}
	}
}
