package events

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/plat5dev/operator/internal/db"
	"github.com/plat5dev/operator/internal/db/dbtest"
)

// writerStore is a migrated database used as the writer role, with no partitions yet.
func writerStore(t *testing.T) *Store {
	t.Helper()
	d := dbtest.New(t)
	ctx := context.Background()
	owner, err := db.Connect(ctx, d.OwnerURL)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	if err := db.Migrate(ctx, owner, d.WriterRole); err != nil {
		t.Fatal(err)
	}
	writer, err := db.Connect(ctx, d.WriterURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(writer.Close)
	return NewStore(writer)
}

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

	// No partition exists yet: the first intent makes its month.
	created, seq, err := s.CreateIntent(ctx, matched("r1", "op_1", "org_1", at))
	if err != nil || !created || seq != 0 {
		t.Fatalf("created %v seq %d err %v", created, seq, err)
	}
	if created, seq, err := s.CreateIntent(ctx, matched("r1", "op_2", "org_2", at.Add(time.Second))); err != nil || created || seq != 0 {
		t.Fatalf("retried intent: created %v seq %d err %v", created, seq, err)
	}
	path := "/nope"
	unmatched := &Intent{RequestID: "r2", OccurredAt: at.UTC().Truncate(time.Millisecond),
		Actor: Actor{Issuer: "https://idp.test", OperatorID: "op_1"}, Method: "GET",
		Nodes: []Node{}, Params: map[string]string{}, Path: &path, IP: "10.0.0.1"}
	if _, _, err := s.CreateIntent(ctx, unmatched); err != nil {
		t.Fatal(err)
	}

	status := 200
	createdID := "01jbzc1c2d3e4f5g6h7j8k9m0n"
	applied, seq, err := s.ApplyOutcome(ctx, "r1", &Outcome{Outcome: OutcomeResponded, Status: &status,
		ResponseBytes: 42, Details: json.RawMessage(`{"role":{"from":"a","to":"b"}}`), CreatedID: &createdID})
	if err != nil || !applied || seq <= 0 {
		t.Fatalf("applied %v seq %d err %v", applied, seq, err)
	}
	if applied, seq2, err := s.ApplyOutcome(ctx, "r1", &Outcome{Outcome: OutcomeRejected, Status: &status}); err != nil || applied || seq2 != 0 {
		t.Fatalf("second outcome: applied %v seq %d err %v", applied, seq2, err)
	}
	if _, _, err := s.ApplyOutcome(ctx, "r9", &Outcome{Outcome: OutcomeRejected, Status: &status}); !errors.Is(err, ErrNotFound) {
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
		if _, _, err := s.CreateIntent(ctx, in); err != nil {
			t.Fatal(err)
		}
	}
	status, created := 201, "01jbx9x9b1c3d5e7f9g1h3j5k7"
	if _, _, err := s.ApplyOutcome(ctx, "r2", &Outcome{Outcome: OutcomeResponded, Status: &status, CreatedID: &created}); err != nil {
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
	// By node: the org's events include its project's.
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
	// Contract 7 parity: ?node_id= matches both nodes and created_id.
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

func TestStorePartitionsAndStale(t *testing.T) {
	s := writerStore(t)
	ctx := context.Background()
	now := time.Now()
	for range 2 {
		if err := s.EnsureAround(ctx, now); err != nil {
			t.Fatal(err)
		}
	}
	for i, age := range []time.Duration{time.Minute, 20 * time.Minute, 2 * time.Hour, 30 * time.Hour} {
		if _, _, err := s.CreateIntent(ctx, matched(fmt.Sprintf("p%d", i), "op_1", "org_1", now.Add(-age))); err != nil {
			t.Fatal(err)
		}
	}
	status := 200
	if _, _, err := s.ApplyOutcome(ctx, "p2", &Outcome{Outcome: OutcomeResponded, Status: &status}); err != nil {
		t.Fatal(err)
	}
	// p0 is too young to be stale, p2 has its outcome, p3 is past the 24-hour window.
	n, err := s.StalePending(ctx, now)
	if err != nil || n != 1 {
		t.Fatalf("stale %d err %v", n, err)
	}
}

func TestStoreExportCommitOrder(t *testing.T) {
	s := writerStore(t)
	ctx := context.Background()
	base := time.Now().Add(-time.Minute).UTC().Truncate(time.Millisecond)

	if _, _, err := s.CreateIntent(ctx, matched("slow", "op_1", "org_1", base)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.CreateIntent(ctx, matched("fast", "op_1", "org_1", base.Add(time.Second))); err != nil {
		t.Fatal(err)
	}
	head, err := s.ExportHead(ctx)
	if err != nil || head != 0 {
		t.Fatalf("pending head: %v head=%d", err, head)
	}
	list, more, err := s.Export(ctx, 0, 10)
	if err != nil || len(list) != 0 || more {
		t.Fatalf("pending only: %v len=%d more=%v", err, len(list), more)
	}

	status := 200
	applied, fastSeq, err := s.ApplyOutcome(ctx, "fast", &Outcome{Outcome: OutcomeResponded, Status: &status})
	if err != nil || !applied || fastSeq <= 0 {
		t.Fatalf("fast outcome: applied=%v seq=%d err=%v", applied, fastSeq, err)
	}
	applied, slowSeq, err := s.ApplyOutcome(ctx, "slow", &Outcome{Outcome: OutcomeResponded, Status: &status})
	if err != nil || !applied || slowSeq <= fastSeq {
		t.Fatalf("slow outcome: applied=%v seq=%d fastSeq=%d err=%v", applied, slowSeq, fastSeq, err)
	}
	// Single-write finalized intent assigns a monotonic finalized_seq.
	rej := matched("instant", "op_1", "org_1", base.Add(2*time.Second))
	rejStatus := 404
	zero := int64(0)
	rej.Outcome = OutcomeRejected
	rej.Status = &rejStatus
	rej.ResponseBytes = &zero
	created, instantSeq, err := s.CreateIntent(ctx, rej)
	if err != nil || !created || instantSeq <= slowSeq {
		t.Fatalf("instant intent: created=%v seq=%d slowSeq=%d err=%v", created, instantSeq, slowSeq, err)
	}

	p1, more1, err := s.Export(ctx, 0, 1)
	if err != nil || !more1 || len(p1) != 1 || p1[0].RequestID != "fast" || p1[0].FinalizedSeq == nil || *p1[0].FinalizedSeq != fastSeq {
		t.Fatalf("page 1: %v more=%v %+v", err, more1, p1)
	}
	c1 := *p1[0].FinalizedSeq
	p2, more2, err := s.Export(ctx, c1, 10)
	if err != nil || more2 || len(p2) != 2 || p2[0].RequestID != "slow" || p2[1].RequestID != "instant" ||
		p2[1].FinalizedSeq == nil || *p2[1].FinalizedSeq != instantSeq {
		t.Fatalf("page 2: %v more=%v %+v c1=%d", err, more2, p2, c1)
	}
	head, err = s.ExportHead(ctx)
	if err != nil || head != instantSeq {
		t.Fatalf("final head: %v head=%d want %d", err, head, instantSeq)
	}
}
