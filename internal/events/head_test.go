package events

import (
	"context"
	"sync"
	"testing"
	"time"
)

func TestHeadSyncIgnoresStaleReadAfterConcurrentAdvance(t *testing.T) {
	h := NewHead()
	h.Advance(5)

	// Reader captures epoch before ExportHead reads stale seq 5.
	epoch := h.Epoch()

	// Concurrently, a local write advances head to 6 before Sync runs.
	h.Advance(6)

	// Waiter caught up at 6 should NOT wake when stale Sync(5, epoch) runs.
	waitCtx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	woke := make(chan bool, 1)
	go func() {
		woke <- h.WaitPast(waitCtx, 6)
	}()
	// Give goroutine time to enter select.
	time.Sleep(10 * time.Millisecond)

	h.Sync(5, epoch)

	h.mu.Lock()
	gotSeq, gotGen := h.seq, h.gen
	h.mu.Unlock()
	if gotSeq != 6 || gotGen != 0 {
		t.Fatalf("after stale Sync: seq=%d gen=%d, want seq=6 gen=0", gotSeq, gotGen)
	}
	if <-woke {
		t.Fatal("stale Sync after concurrent Advance spuriously woke waiter")
	}
}

func TestHeadSyncRealDBResetRewindsAndWakesWaiters(t *testing.T) {
	h := NewHead()
	h.Advance(5)

	// Waiter caught up at 5 waits for new events or a DB reset.
	waitCtx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	woke := make(chan bool, 1)
	go func() {
		woke <- h.WaitPast(waitCtx, 5)
	}()
	time.Sleep(10 * time.Millisecond)

	// Fresh read after DB reset: no Advance happened between Epoch() and Sync().
	epoch := h.Epoch()
	h.Sync(0, epoch)

	h.mu.Lock()
	gotSeq, gotGen := h.seq, h.gen
	h.mu.Unlock()
	if gotSeq != 0 || gotGen != 1 {
		t.Fatalf("after DB reset Sync: seq=%d gen=%d, want seq=0 gen=1", gotSeq, gotGen)
	}
	if !<-woke {
		t.Fatal("real DB reset Sync did not wake waiter")
	}
}

func TestHeadSyncMovesForwardEvenAfterAdvance(t *testing.T) {
	h := NewHead()
	h.Advance(5)

	epoch := h.Epoch()
	h.Advance(6)
	// Another replica advanced even further to 9.
	h.Sync(9, epoch)

	h.mu.Lock()
	gotSeq, gotGen := h.seq, h.gen
	h.mu.Unlock()
	if gotSeq != 9 || gotGen != 0 {
		t.Fatalf("forward Sync: seq=%d gen=%d, want seq=9 gen=0", gotSeq, gotGen)
	}
}

func TestHeadFollowRaceWithAdvanceAndReset(t *testing.T) {
	h := NewHead()
	h.Advance(5)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var (
		mu       sync.Mutex
		pollNum  int
		poll1Hit = make(chan struct{})
		allowP2  = make(chan struct{})
		poll2Hit = make(chan struct{})
	)
	read := func(ctx context.Context) (int64, error) {
		mu.Lock()
		pollNum++
		n := pollNum
		mu.Unlock()
		switch n {
		case 1:
			// Simulate concurrent Advance during first poll read.
			h.Advance(6)
			close(poll1Hit)
			return 5, nil
		case 2:
			// Wait until test has verified poll 1 did not rewind/bump gen and waiter is ready.
			<-allowP2
			close(poll2Hit)
			// Simulate real DB reset on second poll (no Advance during read).
			return 0, nil
		default:
			return 0, nil
		}
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		h.Follow(ctx, read, 5*time.Millisecond, nil)
	}()

	// Wait until poll 1 has run and poll 2 is blocked inside read (so poll 1's Sync has completed).
	<-poll1Hit
	// Wait until poll 2 enters read (which guarantees poll 1's h.Sync(5, epoch) has finished).
	for {
		mu.Lock()
		n := pollNum
		mu.Unlock()
		if n >= 2 {
			break
		}
		time.Sleep(time.Millisecond)
	}

	h.mu.Lock()
	seq1, gen1 := h.seq, h.gen
	h.mu.Unlock()
	if seq1 != 6 || gen1 != 0 {
		t.Fatalf("after concurrent Follow poll 1: seq=%d gen=%d, want seq=6 gen=0", seq1, gen1)
	}

	// Start waiter before allowing poll 2 (real DB reset to 0) to complete.
	waitCtx, waitCancel := context.WithTimeout(context.Background(), time.Second)
	defer waitCancel()
	woke := make(chan bool, 1)
	go func() {
		woke <- h.WaitPast(waitCtx, 6)
	}()
	time.Sleep(10 * time.Millisecond)

	close(allowP2)
	<-poll2Hit
	if !<-woke {
		t.Fatal("Follow real DB reset did not wake waiter")
	}
	h.mu.Lock()
	seq2, gen2 := h.seq, h.gen
	h.mu.Unlock()
	if seq2 != 0 || gen2 != 1 {
		t.Fatalf("after Follow DB reset: seq=%d gen=%d, want seq=0 gen=1", seq2, gen2)
	}

	cancel()
	<-done
}
