package events

import (
	"context"
	"sync"
	"testing"
	"time"
)

func cur(tl string, xid uint64, seq int64) Cursor {
	return Cursor{Timeline: tl, Xid: xid, Seq: seq}
}

func TestHeadSyncIgnoresStaleReadAfterConcurrentAdvance(t *testing.T) {
	h := NewHead()
	h.Advance(cur("tl1", 10, 5))

	// Reader captures epoch before ExportStatus reads stale (10, 5).
	epoch := h.Epoch()

	// Concurrently, a local write advances head to (11, 6) before Sync runs.
	h.Advance(cur("tl1", 11, 6))

	// Waiter caught up at (11, 6) should NOT wake when stale Sync((10, 5), epoch) runs.
	waitCtx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	woke := make(chan bool, 1)
	go func() {
		woke <- h.WaitPast(waitCtx, cur("tl1", 11, 6))
	}()
	time.Sleep(10 * time.Millisecond)

	h.Sync(cur("tl1", 10, 5), epoch)

	h.mu.Lock()
	gotCur, gotGen := h.cur, h.gen
	h.mu.Unlock()
	if gotCur != cur("tl1", 11, 6) || gotGen != 0 {
		t.Fatalf("after stale Sync: cur=%v gen=%d, want (tl1:11:6) gen=0", gotCur, gotGen)
	}
	if <-woke {
		t.Fatal("stale Sync after concurrent Advance spuriously woke waiter")
	}
}

func TestHeadSyncRealDBResetAndTimelineForkWakeWaiters(t *testing.T) {
	h := NewHead()
	h.Advance(cur("tl1", 10, 5))

	waitCtx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	woke := make(chan bool, 1)
	go func() {
		woke <- h.WaitPast(waitCtx, cur("tl1", 10, 5))
	}()
	time.Sleep(10 * time.Millisecond)

	// PITR timeline fork: new timeline even with higher xid/seq bumps gen and wakes waiters.
	epoch := h.Epoch()
	h.Sync(cur("tl2", 12, 7), epoch)

	h.mu.Lock()
	gotCur, gotGen := h.cur, h.gen
	h.mu.Unlock()
	if gotCur != cur("tl2", 12, 7) || gotGen != 1 {
		t.Fatalf("after timeline fork Sync: cur=%v gen=%d, want tl2:12:7 gen=1", gotCur, gotGen)
	}
	if !<-woke {
		t.Fatal("timeline fork Sync did not wake waiter")
	}
}

func TestHeadSyncMovesForwardEvenAfterAdvance(t *testing.T) {
	h := NewHead()
	h.Advance(cur("tl1", 10, 5))

	epoch := h.Epoch()
	h.Advance(cur("tl1", 11, 6))
	h.Sync(cur("tl1", 15, 9), epoch)

	h.mu.Lock()
	gotCur, gotGen := h.cur, h.gen
	h.mu.Unlock()
	if gotCur != cur("tl1", 15, 9) || gotGen != 0 {
		t.Fatalf("forward Sync: cur=%v gen=%d, want tl1:15:9 gen=0", gotCur, gotGen)
	}
}

func TestHeadFollowRaceWithAdvanceAndReset(t *testing.T) {
	h := NewHead()
	h.Advance(cur("tl1", 10, 5))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var (
		mu       sync.Mutex
		pollNum  int
		poll1Hit = make(chan struct{})
		allowP2  = make(chan struct{})
		poll2Hit = make(chan struct{})
	)
	read := func(ctx context.Context) (Cursor, error) {
		mu.Lock()
		pollNum++
		n := pollNum
		mu.Unlock()
		switch n {
		case 1:
			h.Advance(cur("tl1", 11, 6))
			close(poll1Hit)
			return cur("tl1", 10, 5), nil
		case 2:
			<-allowP2
			close(poll2Hit)
			return cur("tl1", 0, 0), nil
		default:
			return cur("tl1", 0, 0), nil
		}
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		h.Follow(ctx, read, 5*time.Millisecond, nil)
	}()

	<-poll1Hit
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
	cur1, gen1 := h.cur, h.gen
	h.mu.Unlock()
	if cur1 != cur("tl1", 11, 6) || gen1 != 0 {
		t.Fatalf("after concurrent Follow poll 1: cur=%v gen=%d, want tl1:11:6 gen=0", cur1, gen1)
	}

	waitCtx, waitCancel := context.WithTimeout(context.Background(), time.Second)
	defer waitCancel()
	woke := make(chan bool, 1)
	go func() {
		woke <- h.WaitPast(waitCtx, cur("tl1", 11, 6))
	}()
	time.Sleep(10 * time.Millisecond)

	close(allowP2)
	<-poll2Hit
	if !<-woke {
		t.Fatal("Follow real DB reset did not wake waiter")
	}
	h.mu.Lock()
	cur2, gen2 := h.cur, h.gen
	h.mu.Unlock()
	if cur2 != cur("tl1", 0, 0) || gen2 != 1 {
		t.Fatalf("after Follow DB reset: cur=%v gen=%d, want tl1:0:0 gen=1", cur2, gen2)
	}

	cancel()
	<-done
}

func TestHeadSyncConcurrentStaleReadDoesNotRegressOrBroadcast(t *testing.T) {
	t.Run("from zero: Sync(100,1, epoch=0) after Sync(101,2, epoch=0) does not regress or close changed", func(t *testing.T) {
		h := NewHead()

		// Both concurrent readers observe epoch 0 before reading Postgres.
		epoch := h.Epoch()
		if epoch != 0 {
			t.Fatalf("initial epoch = %d, want 0", epoch)
		}

		// Reader 2 finishes first with newer cursor (101, 2).
		h.Sync(cur("tl1", 101, 2), epoch)

		h.mu.Lock()
		beforeCh := h.changed
		gotCur, gotGen, gotEpoch := h.cur, h.gen, h.advanceEpoch
		h.mu.Unlock()
		if gotCur != cur("tl1", 101, 2) || gotGen != 0 || gotEpoch != 1 {
			t.Fatalf("after forward Sync: cur=%v gen=%d epoch=%d, want (tl1:101:2) gen=0 epoch=1", gotCur, gotGen, gotEpoch)
		}

		waitCtx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
		defer cancel()
		woke := make(chan bool, 1)
		go func() {
			woke <- h.WaitPast(waitCtx, cur("tl1", 101, 2))
		}()
		time.Sleep(10 * time.Millisecond)

		// Reader 1 arrives late with stale (100, 1) taken at epoch 0.
		h.Sync(cur("tl1", 100, 1), epoch)

		select {
		case <-beforeCh:
			t.Fatal("stale Sync falsely closed h.changed")
		default:
		}
		h.mu.Lock()
		afterCh := h.changed
		gotCur, gotGen, gotEpoch = h.cur, h.gen, h.advanceEpoch
		h.mu.Unlock()
		if afterCh != beforeCh {
			t.Fatal("stale Sync replaced h.changed channel")
		}
		if gotCur != cur("tl1", 101, 2) || gotGen != 0 || gotEpoch != 1 {
			t.Fatalf("after stale Sync: cur=%v gen=%d epoch=%d, want (tl1:101:2) gen=0 epoch=1", gotCur, gotGen, gotEpoch)
		}
		if <-woke {
			t.Fatal("stale Sync spuriously woke waiter")
		}
	})

	t.Run("from initialized head: concurrent Sync advance protects against stale Sync", func(t *testing.T) {
		h := NewHead()
		h.Sync(cur("tl1", 99, 0), 0)

		epoch := h.Epoch()
		h.Sync(cur("tl1", 101, 2), epoch)

		h.mu.Lock()
		beforeCh := h.changed
		h.mu.Unlock()

		h.Sync(cur("tl1", 100, 1), epoch)

		select {
		case <-beforeCh:
			t.Fatal("stale Sync falsely closed h.changed")
		default:
		}
		h.mu.Lock()
		gotCur, gotGen := h.cur, h.gen
		h.mu.Unlock()
		if gotCur != cur("tl1", 101, 2) || gotGen != 0 {
			t.Fatalf("after stale Sync: cur=%v gen=%d, want (tl1:101:2) gen=0", gotCur, gotGen)
		}

		// A fresh read taken with the updated epoch observing a real backward reset still bumps gen and broadcasts.
		freshEpoch := h.Epoch()
		h.Sync(cur("tl1", 100, 1), freshEpoch)
		select {
		case <-beforeCh:
		default:
			t.Fatal("real backward reset Sync did not close h.changed")
		}
		h.mu.Lock()
		gotCur, gotGen = h.cur, h.gen
		h.mu.Unlock()
		if gotCur != cur("tl1", 100, 1) || gotGen != 1 {
			t.Fatalf("after real backward reset: cur=%v gen=%d, want (tl1:100:1) gen=1", gotCur, gotGen)
		}
	})
}
