package events

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"
)

// matched is a read of a project's members in an org: the chain is the org, then the project.
func matched(requestID, operator, organization string, at time.Time) *Intent {
	service, route, email := "identity", "/nodes/{node_id}/members", "a@x.test"
	project := "p_" + organization
	return &Intent{
		RequestID:  requestID,
		OccurredAt: at.UTC().Truncate(time.Millisecond),
		Actor:      Actor{Issuer: "https://idp.test", OperatorID: operator, Email: &email},
		RootID:     &organization,
		Nodes:      []Node{{Kind: "organization", ID: organization}, {Kind: "project", ID: project}},
		Service:    &service,
		Method:     "GET",
		Route:      &route,
		Params:     map[string]string{"node_id": project},
		IP:         "10.0.0.1",
	}
}

func TestStoreWrites(t *testing.T) {
	s := writerStore(t)
	ctx := context.Background()
	at := time.Now()

	// No partition exists yet (or auto-ensured): the first intent ensures its month.
	created, err := s.CreateIntent(ctx, matched("r1", "op_1", "org_1", at))
	if err != nil || !created {
		t.Fatalf("created %v err %v", created, err)
	}
	if created, err := s.CreateIntent(ctx, matched("r1", "op_2", "org_2", at.Add(time.Second))); err != nil || created {
		t.Fatalf("retried intent: created %v err %v", created, err)
	}
	path := "/nope"
	unmatched := &Intent{RequestID: "r2", OccurredAt: at.UTC().Truncate(time.Millisecond),
		Actor: Actor{Issuer: "https://idp.test", OperatorID: "op_1"}, Method: "GET",
		Nodes: []Node{}, Params: map[string]string{}, Path: &path, IP: "10.0.0.1"}
	if _, err := s.CreateIntent(ctx, unmatched); err != nil {
		t.Fatal(err)
	}

	status := 200
	createdID := "01jbzc1c2d3e4f5g6h7j8k9m0n"
	applied, err := s.ApplyOutcome(ctx, "r1", &Outcome{Outcome: OutcomeResponded, Status: &status,
		ResponseBytes: 42, Details: json.RawMessage(`{"role":{"from":"a","to":"b"}}`), CreatedID: &createdID})
	if err != nil || !applied {
		t.Fatalf("applied %v err %v", applied, err)
	}
	if applied, err := s.ApplyOutcome(ctx, "r1", &Outcome{Outcome: OutcomeRejected, Status: &status}); err != nil || applied {
		t.Fatalf("second outcome: applied %v err %v", applied, err)
	}
	if _, err := s.ApplyOutcome(ctx, "r9", &Outcome{Outcome: OutcomeRejected, Status: &status}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("no intent: %v", err)
	}

	list, _, err := s.List(ctx, Filter{Limit: 10, RequestID: "r1"})
	if err != nil || len(list) != 1 {
		t.Fatalf("%d events, err %v", len(list), err)
	}
	e := list[0]
	if e.Actor.OperatorID != "op_1" || e.Outcome != OutcomeResponded || *e.Status != 200 || *e.ResponseBytes != 42 ||
		string(e.Details) != `{"role": {"to": "b", "from": "a"}}` || !e.OccurredAt.Equal(at.UTC().Truncate(time.Millisecond)) ||
		*e.Actor.Email != "a@x.test" || e.Actor.ClientID != nil || e.Path != nil || *e.CreatedID != "01jbzc1c2d3e4f5g6h7j8k9m0n" ||
		*e.RootID != "org_1" || fmt.Sprint(e.Nodes) != "[{organization org_1} {project p_org_1}]" || e.ActingAs != nil {
		t.Fatalf("%+v details %s", e, e.Details)
	}
	if !idTime(e.ID).Equal(e.OccurredAt) {
		t.Fatalf("id time %v, occurred_at %v", idTime(e.ID), e.OccurredAt)
	}

	list, _, _ = s.List(ctx, Filter{Limit: 10, RequestID: "r2"})
	if len(list) != 1 || *list[0].Path != "/nope" || list[0].Route != nil || list[0].Outcome != OutcomePending ||
		list[0].Status != nil || list[0].ResponseBytes != nil || list[0].RootID != nil || len(list[0].Nodes) != 0 {
		t.Fatalf("%+v", list[0])
	}
}

func TestStoreList(t *testing.T) {
	s := writerStore(t)
	ctx := context.Background()
	base := time.Now().Add(-time.Hour).UTC().Truncate(time.Millisecond)
	for i := range 5 {
		org := fmt.Sprintf("org_%d", i%2)
		in := matched(fmt.Sprintf("r%d", i), "op_1", org, base.Add(time.Duration(i)*time.Minute))
		if i == 4 {
			in.Actor.OperatorID = "op_2"
		}
		if i == 3 {
			in.ActingAs = &ActingAs{MemberID: "01jbyb0d1e2f3g4h5j6k7m8n9p", Type: "user"}
		}
		if _, err := s.CreateIntent(ctx, in); err != nil {
			t.Fatal(err)
		}
	}
	status, created := 201, "01jbx9x9b1c3d5e7f9g1h3j5k7"
	if _, err := s.ApplyOutcome(ctx, "r2", &Outcome{Outcome: OutcomeResponded, Status: &status, CreatedID: &created}); err != nil {
		t.Fatal(err)
	}
	ids := func(f Filter) ([]string, bool) {
		t.Helper()
		if f.Limit == 0 {
			f.Limit = 10
		}
		list, more, err := s.List(ctx, f)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, e := range list {
			out = append(out, e.RequestID)
		}
		return out, more
	}
	eq := func(got []string, want ...string) bool { return fmt.Sprint(got) == fmt.Sprint(want) }

	if got, _ := ids(Filter{}); !eq(got, "r4", "r3", "r2", "r1", "r0") {
		t.Fatalf("newest first: %v", got)
	}
	page, more := ids(Filter{Limit: 2})
	if !eq(page, "r4", "r3") || !more {
		t.Fatalf("page 1: %v more %v", page, more)
	}
	first, _, _ := s.List(ctx, Filter{Limit: 2})
	if got, more := ids(Filter{Limit: 2, StartingAfter: first[1].ID}); !eq(got, "r2", "r1") || !more {
		t.Fatalf("page 2: %v more %v", got, more)
	}
	if got, _ := ids(Filter{OperatorID: "op_2"}); !eq(got, "r4") {
		t.Fatalf("operator: %v", got)
	}
	if got, _ := ids(Filter{Params: map[string]string{"node_id": "p_org_1"}}); !eq(got, "r3", "r1") {
		t.Fatalf("params: %v", got)
	}
	if got, _ := ids(Filter{NodeID: "org_0"}); !eq(got, "r4", "r2", "r0") {
		t.Fatalf("node: %v", got)
	}
	if got, _ := ids(Filter{NodeID: "p_org_1"}); !eq(got, "r3", "r1") {
		t.Fatalf("node below: %v", got)
	}
	if got, _ := ids(Filter{ActingAsMember: "01jbyb0d1e2f3g4h5j6k7m8n9p"}); !eq(got, "r3") {
		t.Fatalf("acting as: %v", got)
	}
	if got, _ := ids(Filter{CreatedID: "01jbx9x9b1c3d5e7f9g1h3j5k7"}); !eq(got, "r2") {
		t.Fatalf("created: %v", got)
	}
	if got, _ := ids(Filter{NodeID: "01jbx9x9b1c3d5e7f9g1h3j5k7"}); !eq(got, "r2") {
		t.Fatalf("node_id matches created_id: %v", got)
	}
	after, before := base.Add(time.Minute), base.Add(3*time.Minute)
	if got, _ := ids(Filter{OccurredAfter: &after, OccurredBefore: &before}); !eq(got, "r2", "r1") {
		t.Fatalf("time window: %v", got)
	}
	if got, _ := ids(Filter{Service: "identity", Method: "GET", Route: "/nodes/{node_id}/members", Outcome: OutcomePending}); len(got) != 4 {
		t.Fatalf("exact filters: %v", got)
	}
	if got, _ := ids(Filter{Method: "POST"}); len(got) != 0 {
		t.Fatalf("method: %v", got)
	}
}

func TestStorePartitionsAndSweeper(t *testing.T) {
	s := writerStore(t)
	ctx := context.Background()
	now := time.Now()
	for range 2 {
		if err := s.EnsureAround(ctx, now); err != nil {
			t.Fatal(err)
		}
	}
	for i, age := range []time.Duration{time.Minute, 20 * time.Minute, 2 * time.Hour, 30 * time.Hour} {
		if _, err := s.CreateIntent(ctx, matched(fmt.Sprintf("p%d", i), "op_1", "org_1", now.Add(-age))); err != nil {
			t.Fatal(err)
		}
	}
	status := 200
	if _, err := s.ApplyOutcome(ctx, "p2", &Outcome{Outcome: OutcomeResponded, Status: &status}); err != nil {
		t.Fatal(err)
	}
	// p0 is too young to be stale, p2 has its outcome, p3 is past the 24-hour window.
	n, err := s.StalePending(ctx, now)
	if err != nil || n != 1 {
		t.Fatalf("stale %d err %v", n, err)
	}

	// Sweeper (O4-1 / P4-2) finalizes p1 (20m old) and p3 (30h old) to no_response/status=nil,
	// leaving fresh p0 pending and exposing swept rows to WORM export.
	swept, err := s.SweepStalePending(ctx, 15*time.Minute, 100)
	if err != nil || swept != 2 {
		t.Fatalf("SweepStalePending: swept=%d err=%v, want 2", swept, err)
	}
	list, _, err := s.List(ctx, Filter{Limit: 10, RequestID: "p1"})
	if err != nil || len(list) != 1 || list[0].Outcome != OutcomeNoResponse || list[0].Status != nil {
		t.Fatalf("swept p1 = %+v, err=%v", list, err)
	}
	// Swept events appear in export alongside p2.
	exported, _, err := s.Export(ctx, Cursor{}, 10)
	if err != nil || len(exported) != 3 {
		t.Fatalf("exported after sweep = %d, err=%v, want 3", len(exported), err)
	}
}

func TestStoreExportCommitOrder(t *testing.T) {
	s := writerStore(t)
	ctx := context.Background()
	base := time.Now().Add(-time.Minute).UTC().Truncate(time.Millisecond)

	if _, err := s.CreateIntent(ctx, matched("slow", "op_1", "org_1", base)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateIntent(ctx, matched("fast", "op_1", "org_1", base.Add(time.Second))); err != nil {
		t.Fatal(err)
	}
	st, err := s.ExportStatus(ctx)
	if err != nil || st.Head.Timeline == "" || st.Head.Xid != 0 || st.Head.Seq != 0 {
		t.Fatalf("pending head: %v st=%+v", err, st)
	}
	list, more, err := s.Export(ctx, Cursor{}, 10)
	if err != nil || len(list) != 0 || more {
		t.Fatalf("pending only: %v len=%d more=%v", err, len(list), more)
	}

	status := 200
	if applied, err := s.ApplyOutcome(ctx, "fast", &Outcome{Outcome: OutcomeResponded, Status: &status}); err != nil || !applied {
		t.Fatalf("fast outcome: applied=%v err=%v", applied, err)
	}
	if applied, err := s.ApplyOutcome(ctx, "slow", &Outcome{Outcome: OutcomeResponded, Status: &status}); err != nil || !applied {
		t.Fatalf("slow outcome: applied=%v err=%v", applied, err)
	}
	// Single-write finalized intent assigns a monotonic (finalized_xid, finalized_seq).
	rej := matched("instant", "op_1", "org_1", base.Add(2*time.Second))
	rejStatus := 404
	zero := int64(0)
	rej.Outcome = OutcomeRejected
	rej.Status = &rejStatus
	rej.ResponseBytes = &zero
	if created, err := s.CreateIntent(ctx, rej); err != nil || !created {
		t.Fatalf("instant intent: created=%v err=%v", created, err)
	}

	p1, more1, err := s.Export(ctx, Cursor{}, 1)
	if err != nil || !more1 || len(p1) != 1 || p1[0].RequestID != "fast" || p1[0].ExportCursor.IsZero() {
		t.Fatalf("page 1: %v more=%v %+v", err, more1, p1)
	}
	c1 := p1[0].ExportCursor
	p2, more2, err := s.Export(ctx, c1, 10)
	if err != nil || more2 || len(p2) != 2 || p2[0].RequestID != "slow" || p2[1].RequestID != "instant" ||
		p2[0].ExportCursor.Compare(c1) <= 0 || p2[1].ExportCursor.Compare(p2[0].ExportCursor) <= 0 {
		t.Fatalf("page 2: %v more=%v %+v c1=%v", err, more2, p2, c1)
	}
	head, err := s.ExportHead(ctx)
	if err != nil || head != p2[1].ExportCursor {
		t.Fatalf("final head: %v head=%v want %v", err, head, p2[1].ExportCursor)
	}
}
