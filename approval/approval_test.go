package approval_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/epistemer/errors"
	"github.com/jackc/pgx/v5"

	"github.com/epistemer/auth/approval"
)

// The tests need PostgreSQL: AUTH_TEST_DATABASE_URL names a database where
// they may create and drop schemas. Without it they skip.
var url = os.Getenv("AUTH_TEST_DATABASE_URL")

var (
	ann   = approval.Actor{Kind: "staff", ID: "1"}
	bob   = approval.Actor{Kind: "staff", ID: "2"}
	shop  = approval.Subject{Type: "price_list", ID: "42"}
	start = time.Date(2026, 12, 11, 9, 0, 0, 0, time.UTC)
)

// clock is a time a test moves.
type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

// open connects to a schema of its own holding approval.Schema, dropped when
// the test ends, and returns a way to open another connection to it.
func open(t *testing.T) (*pgx.Conn, func() *pgx.Conn) {
	t.Helper()
	if url == "" {
		t.Skip("AUTH_TEST_DATABASE_URL isn't set")
	}
	ctx := context.Background()
	b := make([]byte, 6)
	rand.Read(b)
	schema := "approval_test_" + hex.EncodeToString(b)
	connect := func() *pgx.Conn {
		t.Helper()
		cfg, err := pgx.ParseConfig(url)
		if err != nil {
			t.Fatal(err)
		}
		cfg.RuntimeParams["search_path"] = schema
		c, err := pgx.ConnectConfig(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close(context.Background()) })
		return c
	}
	admin, err := pgx.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, "create schema "+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		admin.Exec(context.Background(), "drop schema "+schema+" cascade")
		admin.Close(context.Background())
	})
	c := connect()
	if _, err := c.Exec(ctx, approval.Schema); err != nil {
		t.Fatal(err)
	}
	return c, connect
}

// inTx runs f in a transaction it commits, or rolls back if f fails.
func inTx(t *testing.T, c *pgx.Conn, f func(tx pgx.Tx) error) error {
	t.Helper()
	ctx := context.Background()
	tx, err := c.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := f(tx); err != nil {
		tx.Rollback(ctx)
		return err
	}
	return tx.Commit(ctx)
}

func propose(t *testing.T, c *pgx.Conn, s *approval.Proposals, by approval.Actor) int64 {
	t.Helper()
	var id int64
	err := inTx(t, c, func(tx pgx.Tx) (err error) {
		id, err = s.Propose(context.Background(), tx, approval.Proposal{
			Action: "pricing.publish", Subject: shop, Data: []byte(`{"v":3}`), By: by,
		})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func waiting(t *testing.T, c *pgx.Conn, s *approval.Proposals) []approval.Proposal {
	t.Helper()
	ps, err := s.Waiting(context.Background(), c, shop)
	if err != nil {
		t.Fatal(err)
	}
	return ps
}

// §5.17.1, .4: a proposal is kept as proposed, and an approval by someone
// else closes it and returns it whole.
func TestProposeApprove(t *testing.T) {
	c, _ := open(t)
	clk := &clock{start}
	s := approval.New(approval.WithClock(clk.now))
	id := propose(t, c, s, ann)

	ps := waiting(t, c, s)
	if len(ps) != 1 || ps[0].ID != id || ps[0].Action != "pricing.publish" || ps[0].Subject != shop ||
		string(ps[0].Data) != `{"v":3}` || ps[0].By != ann || !ps[0].At.Equal(start) {
		t.Fatalf("Waiting = %+v", ps)
	}

	clk.t = start.Add(time.Hour)
	var got approval.Proposal
	err := inTx(t, c, func(tx pgx.Tx) (err error) {
		got, err = s.Approve(context.Background(), tx, id, bob)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != id || got.By != ann || string(got.Data) != `{"v":3}` {
		t.Fatalf("Approve = %+v", got)
	}
	if ps := waiting(t, c, s); len(ps) != 0 {
		t.Fatalf("still waiting: %+v", ps)
	}
	var approved bool
	var at time.Time
	var kind, who string
	if err := c.QueryRow(context.Background(),
		"select approved, closed_at, closed_kind, closed_id from approval_proposals where id = $1", id).
		Scan(&approved, &at, &kind, &who); err != nil {
		t.Fatal(err)
	}
	if !approved || !at.Equal(start.Add(time.Hour)) || kind != bob.Kind || who != bob.ID {
		t.Fatalf("decision = %v %v %s %s", approved, at, kind, who)
	}
}

// §5.17.2: whoever proposed never approves, and the proposal still waits.
func TestSamePerson(t *testing.T) {
	c, _ := open(t)
	s := approval.New()
	id := propose(t, c, s, ann)
	err := inTx(t, c, func(tx pgx.Tx) error {
		_, err := s.Approve(context.Background(), tx, id, ann)
		return err
	})
	if !errors.Is(err, approval.ErrSamePerson) {
		t.Fatalf("Approve by the proposer = %v, want ErrSamePerson", err)
	}
	if errors.KindOf(err) != errors.Forbidden {
		t.Fatalf("kind = %v", errors.KindOf(err))
	}
	if len(waiting(t, c, s)) != 1 {
		t.Fatal("the proposal stopped waiting")
	}
}

// §5.17.2: a person is a kind and an id; either part differing is someone else.
func TestOtherPerson(t *testing.T) {
	c, _ := open(t)
	s := approval.New()
	for _, by := range []approval.Actor{{Kind: "staff", ID: "9"}, {Kind: "merchant", ID: "1"}} {
		id := propose(t, c, s, ann)
		err := inTx(t, c, func(tx pgx.Tx) error {
			_, err := s.Approve(context.Background(), tx, id, by)
			return err
		})
		if err != nil {
			t.Fatalf("Approve by %+v = %v", by, err)
		}
	}
}

// §5.17.2: the table refuses it too, whatever code writes the row.
func TestSamePersonInTable(t *testing.T) {
	c, _ := open(t)
	s := approval.New()
	id := propose(t, c, s, ann)
	_, err := c.Exec(context.Background(), `update approval_proposals
		set closed_at = now(), approved = true, closed_kind = 'staff', closed_id = '1' where id = $1`, id)
	if err == nil || !strings.Contains(err.Error(), "check") {
		t.Fatalf("the table took the proposer's approval: %v", err)
	}
}

// §5.17.3: a proposal is decided once.
func TestDecidedOnce(t *testing.T) {
	c, _ := open(t)
	s := approval.New()
	ctx := context.Background()
	for _, first := range []string{"approve", "reject"} {
		id := propose(t, c, s, ann)
		err := inTx(t, c, func(tx pgx.Tx) (err error) {
			if first == "approve" {
				_, err = s.Approve(ctx, tx, id, bob)
			} else {
				_, err = s.Reject(ctx, tx, id, bob, "no")
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		for _, again := range []func(tx pgx.Tx) error{
			func(tx pgx.Tx) error {
				_, err := s.Approve(ctx, tx, id, approval.Actor{Kind: "staff", ID: "3"})
				return err
			},
			func(tx pgx.Tx) error { _, err := s.Reject(ctx, tx, id, ann, ""); return err },
		} {
			if err := inTx(t, c, again); !errors.Is(err, approval.ErrNotWaiting) {
				t.Fatalf("after %s: %v, want ErrNotWaiting", first, err)
			}
		}
	}
	if err := inTx(t, c, func(tx pgx.Tx) error { _, err := s.Approve(ctx, tx, 999999, bob); return err }); !errors.Is(err, approval.ErrNotWaiting) {
		t.Fatalf("unknown id: %v", err)
	}
}

// §5.17.3: the table keeps a decision final and what was proposed unchanged.
func TestFinalInTable(t *testing.T) {
	c, _ := open(t)
	s := approval.New()
	ctx := context.Background()
	open := propose(t, c, s, ann)
	if _, err := c.Exec(ctx, "update approval_proposals set data = 'x' where id = $1", open); err == nil {
		t.Fatal("the table let what was proposed change")
	}
	closed := propose(t, c, s, ann)
	if err := inTx(t, c, func(tx pgx.Tx) error { _, err := s.Reject(ctx, tx, closed, bob, ""); return err }); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Exec(ctx, "update approval_proposals set approved = true, reason = '' where id = $1", closed); err == nil {
		t.Fatal("the table let a decision change")
	}
}

// §5.17.4: an approval rolled back with the app's change leaves the proposal
// waiting.
func TestRollback(t *testing.T) {
	c, _ := open(t)
	s := approval.New()
	id := propose(t, c, s, ann)
	failed := errors.New("the action couldn't be carried out")
	err := inTx(t, c, func(tx pgx.Tx) error {
		if _, err := s.Approve(context.Background(), tx, id, bob); err != nil {
			return err
		}
		return failed
	})
	if err != failed {
		t.Fatal(err)
	}
	if len(waiting(t, c, s)) != 1 {
		t.Fatal("a rolled-back approval closed the proposal")
	}
}

// §5.17.4: two decisions at once: the second waits for the first and then
// finds the proposal closed.
func TestConcurrent(t *testing.T) {
	c, connect := open(t)
	c2 := connect()
	s := approval.New()
	ctx := context.Background()
	id := propose(t, c, s, ann)

	tx1, err := c.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Approve(ctx, tx1, id, bob); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		tx2, err := c2.Begin(ctx)
		if err != nil {
			done <- err
			return
		}
		_, err = s.Approve(ctx, tx2, id, approval.Actor{Kind: "staff", ID: "3"})
		tx2.Rollback(ctx)
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("the second decision didn't wait: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	if err := tx1.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, approval.ErrNotWaiting) {
		t.Fatalf("second decision = %v, want ErrNotWaiting", err)
	}
}

// §5.17.5: whoever proposed may withdraw, and anyone may reject, with a reason.
func TestReject(t *testing.T) {
	c, _ := open(t)
	s := approval.New()
	ctx := context.Background()
	for _, by := range []approval.Actor{ann, bob} {
		id := propose(t, c, s, ann)
		reason := "wrong price\nsee the sheet"
		var p approval.Proposal
		err := inTx(t, c, func(tx pgx.Tx) (err error) {
			p, err = s.Reject(ctx, tx, id, by, reason)
			return err
		})
		if err != nil || p.ID != id {
			t.Fatalf("Reject by %+v = %+v, %v", by, p, err)
		}
		var approved bool
		var got string
		if err := c.QueryRow(ctx, "select approved, reason from approval_proposals where id = $1", id).Scan(&approved, &got); err != nil {
			t.Fatal(err)
		}
		if approved || got != reason {
			t.Fatalf("stored %v %q", approved, got)
		}
	}
}

// §5.17.5: a reason is text of up to 1000 characters.
func TestReason(t *testing.T) {
	c, _ := open(t)
	s := approval.New()
	ctx := context.Background()
	id := propose(t, c, s, ann)
	for _, reason := range []string{strings.Repeat("\u00e9", 1001), "bell\a", "\xff", "next\u0085line", "csi\u009b2J"} {
		err := inTx(t, c, func(tx pgx.Tx) error { _, err := s.Reject(ctx, tx, id, bob, reason); return err })
		if !errors.Is(err, approval.ErrReason) {
			t.Fatalf("Reject(%q) = %v, want ErrReason", reason, err)
		}
	}
	err := inTx(t, c, func(tx pgx.Tx) error {
		// A line break, a tab and a right-to-left mark are text.
		_, err := s.Reject(ctx, tx, id, bob, strings.Repeat("\u00e9", 997)+"\n\t\u200f")
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

// §5.17.6: Open lists what someone could be asked to decide.
func TestOpen(t *testing.T) {
	c, _ := open(t)
	clk := &clock{start}
	s := approval.New(approval.WithClock(clk.now))
	ctx := context.Background()
	first := propose(t, c, s, bob)
	clk.t = start.Add(time.Minute)
	propose(t, c, s, ann) // ann's own: not for ann
	clk.t = start.Add(2 * time.Minute)
	closed := propose(t, c, s, bob)
	clk.t = start.Add(3 * time.Minute)
	last := propose(t, c, s, approval.Actor{Kind: "merchant", ID: "1"})
	if err := inTx(t, c, func(tx pgx.Tx) error { _, err := s.Reject(ctx, tx, closed, bob, ""); return err }); err != nil {
		t.Fatal(err)
	}
	ps, err := s.Open(ctx, c, ann, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(ps) != 2 || ps[0].ID != first || ps[1].ID != last {
		t.Fatalf("Open = %+v", ps)
	}
	if ps, _ := s.Open(ctx, c, ann, 1); len(ps) != 1 || ps[0].ID != first {
		t.Fatalf("Open with limit 1 = %+v", ps)
	}
	for _, limit := range []int{0, 1001} {
		if _, err := s.Open(ctx, c, ann, limit); err == nil {
			t.Fatalf("Open took limit %d", limit)
		}
	}
}

// §5.17.1: Propose refuses a proposal with no action, subject or proposer.
func TestProposeNeeds(t *testing.T) {
	c, _ := open(t)
	s := approval.New()
	good := approval.Proposal{Action: "a", Subject: shop, By: ann}
	for name, p := range map[string]approval.Proposal{
		"no action":      {Subject: shop, By: ann},
		"long action":    {Action: strings.Repeat("a", 201), Subject: shop, By: ann},
		"no type":        {Action: "a", Subject: approval.Subject{ID: "1"}, By: ann},
		"no proposer":    {Action: "a", Subject: shop},
		"no kind":        {Action: "a", Subject: shop, By: approval.Actor{ID: "1"}},
		"control char":   {Action: "a\n", Subject: shop, By: ann},
		"C1 control":     {Action: "a\u009b", Subject: shop, By: ann},
		"C1 in an id":    {Action: "a", Subject: approval.Subject{Type: "t", ID: "1\u0085"}, By: ann},
		"no proposer id": {Action: "a", Subject: shop, By: approval.Actor{Kind: "staff"}},
	} {
		err := inTx(t, c, func(tx pgx.Tx) error { _, err := s.Propose(context.Background(), tx, p); return err })
		if err == nil {
			t.Errorf("%s: Propose took %+v", name, p)
		}
	}
	if err := inTx(t, c, func(tx pgx.Tx) error { _, err := s.Propose(context.Background(), tx, good); return err }); err != nil {
		t.Fatal(err)
	}
	if err := inTx(t, c, func(tx pgx.Tx) error { _, err := s.Approve(context.Background(), tx, 1, approval.Actor{}); return err }); err == nil {
		t.Fatal("Approve took no one")
	}
	// An approver whose id the app lost is no one either (§5.17.1).
	if err := inTx(t, c, func(tx pgx.Tx) error {
		_, err := s.Approve(context.Background(), tx, 1, approval.Actor{Kind: "staff"})
		return err
	}); err == nil {
		t.Fatal("Approve took a kind with no id")
	}
}

// events is a Recorder that keeps what it hears, and fails when told to.
type events struct {
	got  []approval.Event
	fail error
}

func (r *events) Record(_ context.Context, _ pgx.Tx, e approval.Event) error {
	if r.fail != nil {
		return r.fail
	}
	r.got = append(r.got, e)
	return nil
}

// §5.17.8: a Recorder hears each proposal and decision, in the transaction.
func TestRecorder(t *testing.T) {
	c, _ := open(t)
	clk := &clock{start}
	rec := &events{}
	s := approval.New(approval.WithClock(clk.now), approval.WithRecorder(rec))
	ctx := context.Background()
	approved := propose(t, c, s, ann)
	rejected := propose(t, c, s, ann)
	withdrawn := propose(t, c, s, ann)
	clk.t = start.Add(time.Hour)
	for _, f := range []func(tx pgx.Tx) error{
		func(tx pgx.Tx) error { _, err := s.Approve(ctx, tx, approved, bob); return err },
		func(tx pgx.Tx) error { _, err := s.Reject(ctx, tx, rejected, bob, "too high"); return err },
		func(tx pgx.Tx) error { _, err := s.Reject(ctx, tx, withdrawn, ann, "mine"); return err },
	} {
		if err := inTx(t, c, f); err != nil {
			t.Fatal(err)
		}
	}
	want := []struct {
		kind approval.EventKind
		id   int64
		by   approval.Actor
		at   time.Time
	}{
		{approval.Proposed, approved, ann, start},
		{approval.Proposed, rejected, ann, start},
		{approval.Proposed, withdrawn, ann, start},
		{approval.Approved, approved, bob, start.Add(time.Hour)},
		{approval.Rejected, rejected, bob, start.Add(time.Hour)},
		{approval.Withdrawn, withdrawn, ann, start.Add(time.Hour)},
	}
	if len(rec.got) != len(want) {
		t.Fatalf("heard %d events: %+v", len(rec.got), rec.got)
	}
	for i, w := range want {
		e := rec.got[i]
		if e.Kind != w.kind || e.Proposal.ID != w.id || e.By != w.by || !e.At.Equal(w.at) ||
			e.Proposal.Subject != shop || e.Proposal.By != ann || e.Proposal.Action != "pricing.publish" {
			t.Errorf("event %d = %+v, want %+v", i, e, w)
		}
	}
	if rec.got[4].Reason != "too high" || rec.got[5].Reason != "mine" {
		t.Errorf("reasons = %q, %q", rec.got[4].Reason, rec.got[5].Reason)
	}
}

// §5.17.8: a Recorder that fails fails the call, so nothing is kept.
func TestRecorderFails(t *testing.T) {
	c, _ := open(t)
	rec := &events{}
	s := approval.New(approval.WithRecorder(rec))
	ctx := context.Background()
	id := propose(t, c, s, ann)
	rec.fail = errors.New("the trail is down")
	err := inTx(t, c, func(tx pgx.Tx) error { _, err := s.Approve(ctx, tx, id, bob); return err })
	if !errors.Is(err, rec.fail) {
		t.Fatalf("Approve = %v, want the recorder's error", err)
	}
	err = inTx(t, c, func(tx pgx.Tx) error {
		_, err := s.Propose(ctx, tx, approval.Proposal{Action: "a", Subject: shop, By: ann})
		return err
	})
	if !errors.Is(err, rec.fail) {
		t.Fatalf("Propose = %v, want the recorder's error", err)
	}
	if ps := waiting(t, c, s); len(ps) != 1 || ps[0].ID != id {
		t.Fatalf("Waiting = %+v, want only the first proposal, still waiting", ps)
	}
}
