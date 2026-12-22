package accesspg_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/epistemer/errors"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/epistemer/auth"
	"github.com/epistemer/auth/access"
	"github.com/epistemer/auth/accesspg"
	"github.com/epistemer/auth/authtest"
)

var (
	payoutApprove = access.Permission("pg.payout.approve", "Approve payouts")
	reportView    = access.Permission("pg.report.view", "View reports", auth.Unverified)
	talkEdit      = access.ScopedPermission("pg.talk.edit", "Edit one's own talks", "talk")
)

var bg = context.Background()

// pool returns a pool on a schema of its own in the database that
// AUTH_TEST_DATABASE_URL names, with Schema applied unless bare. Without the
// variable the test is skipped; CI sets it on Linux.
func pool(t *testing.T, bare bool) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("AUTH_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("AUTH_TEST_DATABASE_URL is not set")
	}
	b := make([]byte, 6)
	rand.Read(b)
	schema := "accesspg_" + hex.EncodeToString(b)
	admin, err := pgx.Connect(bg, dsn)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(bg, "create schema "+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		admin.Exec(bg, "drop schema "+schema+" cascade")
		admin.Close(bg)
	})
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	p, err := pgxpool.NewWithConfig(bg, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	if !bare {
		if _, err := p.Exec(bg, accesspg.Schema); err != nil {
			t.Fatal(err)
		}
	}
	return p
}

func newAccess(t *testing.T, opts ...accesspg.Option) (*accesspg.Access, *pgxpool.Pool) {
	t.Helper()
	p := pool(t, false)
	ac, err := accesspg.New(bg, p, opts...)
	if err != nil {
		t.Fatal(err)
	}
	return ac, p
}

// tx runs fn in a transaction and commits it unless fn fails.
func tx(t *testing.T, p *pgxpool.Pool, fn func(pgx.Tx) error) error {
	t.Helper()
	return pgx.BeginFunc(bg, p, fn)
}

func TestSchemaMissing(t *testing.T) {
	p := pool(t, true)
	if _, err := accesspg.New(bg, p); !errors.Is(err, accesspg.ErrSchema) {
		t.Fatalf("New without the tables: %v", err)
	}
	if _, err := p.Exec(bg, accesspg.Schema); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := accesspg.New(bg, p); err != nil {
			t.Fatalf("New with the tables: %v", err)
		}
	}
	if _, err := p.Exec(bg, "delete from auth_access_groups where id = 'root'"); err != nil {
		t.Fatal(err)
	}
	ac, err := accesspg.New(bg, p)
	if err != nil {
		t.Fatal(err)
	}
	if gs, _ := ac.Groups(bg, p); len(gs) != 1 || gs[0].ID != access.Root {
		t.Errorf("New didn't make root again: %v", gs)
	}
}

// The point of the package (A40): a change of power commits or rolls back
// with the app's own transaction, and inside it the transaction sees its own
// change while others don't.
func TestJoinsTheAppsTransaction(t *testing.T) {
	ac, p := newAccess(t)
	if _, err := p.Exec(bg, "create table approvals (id int primary key)"); err != nil {
		t.Fatal(err)
	}
	var g access.Group
	err := tx(t, p, func(x pgx.Tx) (err error) {
		g, err = ac.CreateGroup(bg, x, "Finance")
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	ac.Grant(bg, p, g.ID, payoutApprove)

	boom := errors.New("the approval failed")
	err = tx(t, p, func(x pgx.Tx) error {
		if err := ac.Join(bg, x, "u1", g.ID); err != nil {
			return err
		}
		if err := ac.Check(bg, x, "u1", payoutApprove); err != nil {
			t.Errorf("the transaction doesn't see its own Join: %v", err)
		}
		if err := ac.Check(bg, p, "u1", payoutApprove); !errors.Is(err, auth.ErrForbidden) {
			t.Errorf("another connection sees an uncommitted Join: %v", err)
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatal(err)
	}
	if err := ac.Check(bg, p, "u1", payoutApprove); !errors.Is(err, auth.ErrForbidden) {
		t.Errorf("a rolled-back Join holds: %v", err)
	}

	err = tx(t, p, func(x pgx.Tx) error {
		if _, err := x.Exec(bg, "insert into approvals values (1)"); err != nil {
			return err
		}
		return ac.Join(bg, x, "u1", g.ID)
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := ac.Check(bg, p, "u1", payoutApprove); err != nil {
		t.Errorf("a committed Join doesn't hold: %v", err)
	}
}

// A refusal runs no failing statement: the caller's transaction stays usable
// and commits what else it did.
func TestRefusalsLeaveTheTransactionUsable(t *testing.T) {
	ac, p := newAccess(t)
	ac.Join(bg, p, "u1", access.Root)
	undeclared := &access.Perm{}
	err := tx(t, p, func(x pgx.Tx) error {
		g, err := ac.CreateGroup(bg, x, "Ops")
		if err != nil {
			return err
		}
		refusals := map[string]error{
			"Join a missing group":       ac.Join(bg, x, "u2", "nope"),
			"Join with a zero byte":      ac.Join(bg, x, "u\x00", g.ID),
			"Join with no user":          ac.Join(bg, x, "", g.ID),
			"Join a group id not UTF-8":  ac.Join(bg, x, "u2", "\xff"),
			"Grant to a missing group":   ac.Grant(bg, x, "nope", payoutApprove),
			"Grant an undeclared handle": ac.Grant(bg, x, g.ID, undeclared),
			"Withdraw from nowhere":      ac.Withdraw(bg, x, "nope", payoutApprove),
			"Leave a missing group":      ac.Leave(bg, x, "u1", "nope"),
			"Leave root's last member":   ac.Leave(bg, x, "u1", access.Root),
			"RemoveUser root's last":     ac.RemoveUser(bg, x, "u1"),
			"Rename root":                ac.RenameGroup(bg, x, access.Root, "Mine"),
			"Rename a missing group":     ac.RenameGroup(bg, x, "nope", "x"),
			"Rename with a zero byte":    ac.RenameGroup(bg, x, g.ID, "a\x00b"),
			"Delete root":                ac.DeleteGroup(bg, x, access.Root),
			"Delete a missing group":     ac.DeleteGroup(bg, x, "no\x00pe"),
		}
		for name, err := range refusals {
			if err == nil {
				t.Errorf("%s: no refusal", name)
			}
		}
		if _, err := ac.CreateGroup(bg, x, "bad\x00name"); err == nil {
			t.Error("a group name with a zero byte")
		}
		if err := ac.Check(bg, x, "u\x00", payoutApprove); !errors.Is(err, auth.ErrForbidden) {
			t.Errorf("Check with a zero byte: %v", err)
		}
		return ac.Grant(bg, x, g.ID, payoutApprove)
	})
	if err != nil {
		t.Fatalf("the transaction after the refusals: %v", err)
	}
	if gs, _ := ac.Groups(bg, p); len(gs) != 2 {
		t.Errorf("what the transaction made didn't commit: %v", gs)
	}
	for _, err := range []error{
		ac.Leave(bg, p, "u1", access.Root),
		ac.RemoveUser(bg, p, "u1"),
		ac.RenameGroup(bg, p, access.Root, "x"),
		ac.DeleteGroup(bg, p, access.Root),
	} {
		if !errors.Is(err, auth.ErrForbidden) {
			t.Errorf("a refusal about root is not ErrForbidden: %v", err)
		}
	}
}

// §5.10.2–4 as access keeps them.
func TestRoot(t *testing.T) {
	ac, p := newAccess(t)
	if err := ac.Join(bg, p, "u1", access.Root); err != nil {
		t.Fatal(err)
	}
	later := access.Lookup("pg.shop.close")
	if later == nil { // declared after root was made, once per process
		later = access.Permission("pg.shop.close", "Close the shop")
	}
	if err := ac.Check(bg, p, "u1", later); err != nil {
		t.Errorf("root and a permission declared later: %v", err)
	}
	if got, _ := ac.Granted(bg, p, access.Root); !slices.Contains(got, later) {
		t.Errorf("root's grants miss a permission declared later")
	}
	if err := ac.Leave(bg, p, "u1", access.Root); !errors.Is(err, auth.ErrForbidden) {
		t.Errorf("root's last member left: %v", err)
	}
	if m, _ := ac.Members(bg, p, access.Root); len(m) != 1 {
		t.Errorf("root's members %v", m)
	}
	ac.Join(bg, p, "u2", access.Root)
	if err := ac.Leave(bg, p, "u1", access.Root); err != nil {
		t.Errorf("one of two root members leaving: %v", err)
	}
	if err := ac.RemoveUser(bg, p, "u2"); !errors.Is(err, auth.ErrForbidden) {
		t.Errorf("root's last member removed: %v", err)
	}
	if err := ac.Leave(bg, p, "u9", access.Root); err != nil {
		t.Errorf("a non-member leaving root: %v", err)
	}
	if gs, _ := ac.GroupsOf(bg, p, "u2"); len(gs) != 1 {
		t.Errorf("RemoveUser of root's last member changed something: %v", gs)
	}
}

// RemoveUser takes a user out of every group at once, or out of none.
func TestRemoveUser(t *testing.T) {
	ac, p := newAccess(t)
	ac.Join(bg, p, "u1", access.Root)
	ac.Join(bg, p, "u2", access.Root)
	g, _ := ac.CreateGroup(bg, p, "Finance")
	ac.Join(bg, p, "u2", g.ID)
	if err := ac.RemoveUser(bg, p, "u2"); err != nil {
		t.Fatal(err)
	}
	if gs, _ := ac.GroupsOf(bg, p, "u2"); len(gs) != 0 {
		t.Errorf("after RemoveUser: %v", gs)
	}
	if err := ac.RemoveUser(bg, p, "u7"); err != nil {
		t.Errorf("RemoveUser of a stranger: %v", err)
	}
}

// Two transactions that each take a different member out of a root of two
// can't both commit: root keeps one member (§5.10.4), under read committed
// and under repeatable read.
func TestRootRace(t *testing.T) {
	for _, iso := range []pgx.TxIsoLevel{pgx.ReadCommitted, pgx.RepeatableRead} {
		t.Run(string(iso), func(t *testing.T) {
			ac, p := newAccess(t)
			ac.Join(bg, p, "u1", access.Root)
			ac.Join(bg, p, "u2", access.Root)
			first, err := p.BeginTx(bg, pgx.TxOptions{IsoLevel: iso})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { first.Rollback(bg) })
			second, err := p.BeginTx(bg, pgx.TxOptions{IsoLevel: iso})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { second.Rollback(bg) })
			// Both see two members before either acts.
			for _, x := range []pgx.Tx{first, second} {
				if m, _ := ac.Members(bg, x, access.Root); len(m) != 2 {
					t.Fatalf("members %v", m)
				}
			}
			if err := ac.Leave(bg, first, "u1", access.Root); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				err := ac.Leave(bg, second, "u2", access.Root)
				if err == nil {
					err = second.Commit(bg)
				} else {
					second.Rollback(bg)
				}
				done <- err
			}()
			select {
			case err := <-done:
				t.Fatalf("the second removal didn't wait for the first: %v", err)
			case <-time.After(200 * time.Millisecond):
			}
			if err := first.Commit(bg); err != nil {
				t.Fatal(err)
			}
			err = <-done
			var pe *pgconn.PgError
			switch {
			case errors.Is(err, auth.ErrForbidden):
			case errors.As(err, &pe) && pe.Code == "40001" && iso == pgx.RepeatableRead:
			default:
				t.Errorf("the second removal: %v", err)
			}
			if m, _ := ac.Members(bg, p, access.Root); len(m) != 1 {
				t.Errorf("root's members after the race: %v", m)
			}
		})
	}
}

// Many concurrent removals from a root of many still leave one member.
func TestRootManyRemovals(t *testing.T) {
	ac, p := newAccess(t)
	const n = 8
	for i := range n {
		ac.Join(bg, p, auth.UserID("u"+string(rune('a'+i))), access.Root)
	}
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			tx(t, p, func(x pgx.Tx) error {
				return ac.RemoveUser(bg, x, auth.UserID("u"+string(rune('a'+i))))
			})
		})
	}
	wg.Wait()
	if m, _ := ac.Members(bg, p, access.Root); len(m) != 1 {
		t.Errorf("root's members: %v", m)
	}
}

// Removals through the pool, not a transaction, are each wrapped in one, so
// they keep a root member too (review 0030, finding 2).
func TestRootRemovalsOnThePool(t *testing.T) {
	ac, p := newAccess(t)
	for round := range 5 {
		const n = 8
		users := make([]auth.UserID, n)
		for i := range n {
			users[i] = auth.UserID(fmt.Sprintf("r%d-%d", round, i))
			ac.Join(bg, p, users[i], access.Root)
		}
		var wg sync.WaitGroup
		for i := range n {
			wg.Go(func() {
				if i%2 == 0 {
					ac.Leave(bg, p, users[i], access.Root)
				} else {
					ac.RemoveUser(bg, p, users[i])
				}
			})
		}
		wg.Wait()
		if m, _ := ac.Members(bg, p, access.Root); len(m) != 1 {
			t.Fatalf("round %d: root's members %v", round, m)
		}
		if _, err := p.Exec(bg, "delete from auth_access_members"); err != nil {
			t.Fatal(err)
		}
	}
}

// A group deleted while another transaction joins it: the Join waits, and the
// membership goes with the group.
func TestDeleteWhileJoining(t *testing.T) {
	ac, p := newAccess(t)
	g, _ := ac.CreateGroup(bg, p, "Temp")
	joining, err := p.Begin(bg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { joining.Rollback(bg) })
	if err := ac.Join(bg, joining, "u1", g.ID); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- ac.DeleteGroup(bg, p, g.ID) }()
	time.Sleep(100 * time.Millisecond)
	if err := joining.Commit(bg); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if gs, _ := ac.GroupsOf(bg, p, "u1"); len(gs) != 0 {
		t.Errorf("a membership outlived its group: %v", gs)
	}
	if err := ac.Join(bg, p, "u1", g.ID); err == nil {
		t.Error("joined a deleted group")
	}
}

// A Join that races a DeleteGroup of the same group is refused cleanly, and
// its transaction stays usable: the Join waits for the delete to end, then
// finds no group, rather than failing on the foreign key.
func TestJoinWhileDeleting(t *testing.T) {
	ac, p := newAccess(t)
	g, _ := ac.CreateGroup(bg, p, "Temp")
	deleting, err := p.Begin(bg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { deleting.Rollback(bg) })
	if err := ac.DeleteGroup(bg, deleting, g.ID); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- tx(t, p, func(x pgx.Tx) error {
			if err := ac.Join(bg, x, "u1", g.ID); err == nil {
				t.Error("joined a group being deleted")
			}
			_, err := ac.CreateGroup(bg, x, "After") // the transaction still works
			return err
		})
	}()
	time.Sleep(100 * time.Millisecond)
	if err := deleting.Commit(bg); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Errorf("the joining transaction: %v", err)
	}
}

func TestGroups(t *testing.T) {
	ac, p := newAccess(t)
	f, _ := ac.CreateGroup(bg, p, "Finance")
	s, _ := ac.CreateGroup(bg, p, "Audit")
	if err := ac.RenameGroup(bg, p, s.ID, "Support"); err != nil {
		t.Fatal(err)
	}
	gs, _ := ac.Groups(bg, p)
	var names []string
	for _, g := range gs {
		names = append(names, g.Name)
	}
	if strings.Join(names, ",") != "Finance,Root,Support" {
		t.Errorf("groups %v", names)
	}
	ac.Join(bg, p, "u1", f.ID)
	ac.Join(bg, p, "u1", s.ID)
	ac.Join(bg, p, "u1", s.ID) // twice is once
	ac.Join(bg, p, "u2", s.ID)
	if gs, _ := ac.GroupsOf(bg, p, "u1"); len(gs) != 2 || gs[0].ID != f.ID || gs[1].ID != s.ID {
		t.Errorf("GroupsOf %v", gs)
	}
	if m, _ := ac.Members(bg, p, s.ID); !slices.Equal(m, []auth.UserID{"u1", "u2"}) {
		t.Errorf("Members %v", m)
	}
	if _, err := ac.Members(bg, p, "nope"); err == nil {
		t.Error("Members of a missing group")
	}
	ac.Grant(bg, p, f.ID, payoutApprove)
	ac.Grant(bg, p, f.ID, reportView)
	ac.Grant(bg, p, f.ID, reportView)
	if got, _ := ac.Granted(bg, p, f.ID); len(got) != 2 || got[0] != payoutApprove || got[1] != reportView {
		t.Errorf("Granted %v", got)
	}
	if err := ac.DeleteGroup(bg, p, f.ID); err != nil {
		t.Fatal(err)
	}
	if gs, _ := ac.GroupsOf(bg, p, "u1"); len(gs) != 1 {
		t.Errorf("a deleted group's membership stayed: %v", gs)
	}
	var grants int
	p.QueryRow(bg, "select count(*) from auth_access_grants").Scan(&grants)
	if grants != 0 {
		t.Errorf("a deleted group's grants stayed: %d", grants)
	}
	if _, err := ac.Granted(bg, p, f.ID); err == nil {
		t.Error("Granted of a deleted group")
	}
}

// §5.10.5: a grant whose key is no longer declared is ignored by checks,
// listed by Stale and never deleted.
func TestStale(t *testing.T) {
	ac, p := newAccess(t)
	g, _ := ac.CreateGroup(bg, p, "Old")
	ac.Join(bg, p, "u1", g.ID)
	ac.Grant(bg, p, g.ID, payoutApprove)
	// A permission removed from the code leaves its grant behind.
	if _, err := p.Exec(bg, "insert into auth_access_grants values ($1, 'pg.gone')", string(g.ID)); err != nil {
		t.Fatal(err)
	}
	if got, _ := ac.Stale(bg, p); !slices.Equal(got, []string{"pg.gone"}) {
		t.Errorf("Stale %v", got)
	}
	if got, _ := ac.Granted(bg, p, g.ID); len(got) != 1 || got[0] != payoutApprove {
		t.Errorf("Granted lists a stale key: %v", got)
	}
	// A handle that isn't the one declared for its key grants and passes
	// nothing, even for a key that is declared.
	forged := &access.Perm{}
	for _, err := range []error{ac.Grant(bg, p, g.ID, forged), ac.Withdraw(bg, p, g.ID, forged)} {
		if err == nil {
			t.Error("an undeclared handle was granted or withdrawn")
		}
	}
	if err := ac.Check(bg, p, "u1", forged); !errors.Is(err, auth.ErrForbidden) {
		t.Errorf("an undeclared handle passes: %v", err)
	}
	var n int
	p.QueryRow(bg, "select count(*) from auth_access_grants where perm = 'pg.gone'").Scan(&n)
	if n != 1 {
		t.Errorf("the stale grant was deleted")
	}
}

// §5.10.3 through a real request: Can is a requirement of auth.Require.
func TestCan(t *testing.T) {
	ac, p := newAccess(t)
	k := authtest.New(t, auth.WithPolicy(func(context.Context, auth.User) auth.Policy {
		return auth.Policy{AllowUnverified: true}
	}))
	ok := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	web := k.Auth.Load(auth.Bearer())
	mux := http.NewServeMux()
	mux.Handle("/payouts", web(k.Auth.Require(ac.Can(payoutApprove))(ok)))
	if code := get(mux, "/payouts"); code != http.StatusUnauthorized {
		t.Errorf("without a session: %d", code)
	}

	g, _ := ac.CreateGroup(bg, p, "Staff")
	ac.Grant(bg, p, g.ID, payoutApprove)
	ac.Grant(bg, p, g.ID, reportView)
	sess := &auth.Session{User: "u1"}
	if err := ac.Can(payoutApprove).Check(bg, sess); !errors.Is(err, auth.ErrNotVerified) {
		t.Errorf("an unverified session on a verified permission: %v", err)
	}
	if err := ac.Can(reportView).Check(bg, sess); !errors.Is(err, auth.ErrForbidden) {
		t.Errorf("a user in no group: %v", err)
	}
	ac.Join(bg, p, "u1", g.ID)
	if err := ac.Can(reportView).Check(bg, sess); err != nil {
		t.Errorf("an unverified session on an Unverified permission: %v", err)
	}
	sess.Verified = true
	if err := ac.Can(payoutApprove).Check(bg, sess); err != nil {
		t.Errorf("a verified session: %v", err)
	}
	if err := ac.Can(payoutApprove).Check(bg, nil); !errors.Is(err, auth.ErrNoSession) {
		t.Errorf("no session: %v", err)
	}
	if err := ac.Can(&access.Perm{}).Check(bg, sess); !errors.Is(err, auth.ErrForbidden) {
		t.Errorf("an undeclared handle: %v", err)
	}
	type leveled interface{ RequiredLevel() auth.Level }
	if l := ac.Can(reportView).(leveled).RequiredLevel(); l != auth.Unverified {
		t.Errorf("RequiredLevel of an Unverified permission: %v", l)
	}
	if l := ac.Can(&access.Perm{}).(leveled).RequiredLevel(); l != auth.Verified {
		t.Errorf("RequiredLevel of an undeclared handle: %v", l)
	}
}

// A48: Pooled answers as Access does, through the pool, and has the method
// set a guard over auth/access asks for.
func TestPooled(t *testing.T) {
	ac, p := newAccess(t)
	var guard interface {
		Can(*access.Perm) auth.Requirement
		Check(context.Context, auth.UserID, *access.Perm) error
	} = ac.Pooled()
	if err := guard.Check(bg, "u1", payoutApprove); !errors.Is(err, auth.ErrForbidden) {
		t.Errorf("a user in no group: %v", err)
	}
	g, err := ac.CreateGroup(bg, p, "Staff")
	if err != nil {
		t.Fatal(err)
	}
	if err := ac.Grant(bg, p, g.ID, payoutApprove); err != nil {
		t.Fatal(err)
	}
	if err := ac.Join(bg, p, "u1", g.ID); err != nil {
		t.Fatal(err)
	}
	if err := guard.Check(bg, "u1", payoutApprove); err != nil {
		t.Errorf("a member of a group granted it: %v", err)
	}
	if err := guard.Check(bg, "u1", reportView); !errors.Is(err, auth.ErrForbidden) {
		t.Errorf("a permission the group wasn't granted: %v", err)
	}
	verified := &auth.Session{User: "u1", Verified: true}
	if err := guard.Can(payoutApprove).Check(bg, verified); err != nil {
		t.Errorf("Can for a verified member: %v", err)
	}
	// What Can refuses: each of these would pass if Pooled.Can admitted.
	for name, c := range map[string]struct {
		perm *access.Perm
		s    *auth.Session
		want error
	}{
		"a permission the group wasn't granted": {reportView, verified, auth.ErrForbidden},
		"a user in no group":                    {payoutApprove, &auth.Session{User: "u2", Verified: true}, auth.ErrForbidden},
		"no session":                            {payoutApprove, nil, auth.ErrNoSession},
	} {
		if err := guard.Can(c.perm).Check(bg, c.s); !errors.Is(err, c.want) {
			t.Errorf("Can, %s: %v, want %v", name, err, c.want)
		}
	}
	// No stale read: the next check sees a member who left.
	if err := ac.Leave(bg, p, "u1", g.ID); err != nil {
		t.Fatal(err)
	}
	if err := guard.Check(bg, "u1", payoutApprove); !errors.Is(err, auth.ErrForbidden) {
		t.Errorf("a member who left: %v", err)
	}
	if err := guard.Can(payoutApprove).Check(bg, verified); !errors.Is(err, auth.ErrForbidden) {
		t.Errorf("Can for a member who left: %v", err)
	}
	// A failing database is neither an answer of yes nor of no.
	gone, cancel := context.WithCancel(bg)
	cancel()
	if err := guard.Check(gone, "u1", payoutApprove); err == nil || errors.Is(err, auth.ErrForbidden) {
		t.Errorf("a cancelled context: %v, want the database's error", err)
	}
}

func TestZeroPooledPanics(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("Check on the zero Pooled didn't panic")
		}
	}()
	var z accesspg.Pooled
	z.Check(bg, "u1", payoutApprove)
}

func get(h http.Handler, path string) int {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "https://shop.example"+path, nil))
	return w.Code
}

// §5.10.7–9 as access keeps them.
func TestScoped(t *testing.T) {
	owners := map[string]auth.UserID{"3": "u1", "4": "u2"}
	outage := errors.New("the database is down")
	var fail bool
	owner := func(_ context.Context, kind, id string) (auth.UserID, error) {
		if fail {
			return "", outage
		}
		return owners[id], nil
	}
	ac, p := newAccess(t, accesspg.WithOwner(owner))
	g, _ := ac.CreateGroup(bg, p, "Speakers")
	ac.Grant(bg, p, g.ID, talkEdit)
	ac.Join(bg, p, "u1", g.ID)
	ac.Join(bg, p, "u2", g.ID)
	ac.Join(bg, p, "u9", access.Root)
	talk := func(id string) auth.Resource { return auth.Resource{Kind: "talk", ID: id} }
	cases := []struct {
		user auth.UserID
		id   string
		want error
	}{
		{"u1", "3", nil},
		{"u1", "4", auth.ErrForbidden},
		{"u2", "4", nil},
		{"u1", "5", auth.ErrForbidden},
		{"u9", "3", auth.ErrForbidden}, // root owns nothing
		{"u1", "", auth.ErrForbidden},
		{"u1", "3\x00", auth.ErrForbidden},
		{"u1", strings.Repeat("3", 257), auth.ErrForbidden},
	}
	for _, c := range cases {
		err := ac.CheckOn(bg, p, c.user, talkEdit, talk(c.id))
		if (c.want == nil) != (err == nil) || (c.want != nil && !errors.Is(err, c.want)) {
			t.Errorf("CheckOn(%s, talk %q): %v", c.user, c.id, err)
		}
	}
	sess := &auth.Session{User: "u1", Verified: true}
	if err := ac.CanOn(talkEdit, talk("3")).Check(bg, sess); err != nil {
		t.Errorf("CanOn on one's own talk: %v", err)
	}
	if err := ac.CanOn(talkEdit, talk("4")).Check(bg, sess); !errors.Is(err, auth.ErrForbidden) {
		t.Errorf("CanOn on another's talk: %v", err)
	}
	if err := ac.CanOn(payoutApprove, talk("4")).Check(bg, sess); !errors.Is(err, auth.ErrForbidden) {
		t.Errorf("CanOn of an unscoped permission one doesn't hold: %v", err)
	}
	fail = true
	if err := ac.CheckOn(bg, p, "u1", talkEdit, talk("3")); !errors.Is(err, outage) {
		t.Errorf("an Owner outage: %v", err)
	}
	mustPanic(t, "another kind", func() { ac.CanOn(talkEdit, auth.Resource{Kind: "invoice", ID: "1"}) })
	bare, _ := newAccess(t)
	mustPanic(t, "no WithOwner", func() { bare.CheckOn(bg, p, "u7", talkEdit, talk("3")) })
}

func mustPanic(t *testing.T, name string, f func()) {
	t.Helper()
	defer func() {
		if recover() == nil {
			t.Errorf("%s: no panic", name)
		}
	}()
	f()
}

// The reads run in a read-only transaction, as an app's reports do.
func TestReadsInAReadOnlyTransaction(t *testing.T) {
	ac, p := newAccess(t)
	g, _ := ac.CreateGroup(bg, p, "Finance")
	ac.Grant(bg, p, g.ID, payoutApprove)
	ac.Join(bg, p, "u1", g.ID)
	x, err := p.BeginTx(bg, pgx.TxOptions{AccessMode: pgx.ReadOnly, IsoLevel: pgx.RepeatableRead})
	if err != nil {
		t.Fatal(err)
	}
	defer x.Rollback(bg)
	if err := ac.Check(bg, x, "u1", payoutApprove); err != nil {
		t.Error(err)
	}
	if _, err := ac.Members(bg, x, g.ID); err != nil {
		t.Error(err)
	}
	if _, err := ac.Granted(bg, x, g.ID); err != nil {
		t.Error(err)
	}
	if _, err := ac.Groups(bg, x); err != nil {
		t.Error(err)
	}
	if _, err := ac.GroupsOf(bg, x, "u1"); err != nil {
		t.Error(err)
	}
	if _, err := ac.Stale(bg, x); err != nil {
		t.Error(err)
	}
}

// A49: an app with its own rule for who stays in charge lets root's last
// member go through WithLastMember, in the same transaction.
func TestWithLastMember(t *testing.T) {
	type call struct {
		u       auth.UserID
		leaving []access.GroupID
	}
	var calls []call
	errNoManager := auth.ErrForbidden.Wrap(errors.New("nobody else can manage the staff"))
	managers := access.GroupID("")
	check := func(ctx context.Context, q accesspg.Querier, u auth.UserID, leaving []access.GroupID) error {
		calls = append(calls, call{u, leaving})
		if _, ok := q.(pgx.Tx); !ok {
			t.Errorf("the check ran outside a transaction: %T", q)
		}
		// The app's rule: somebody stays in its managers group once u is
		// out of the groups u leaves. It runs on the caller's Querier, so it
		// sees that transaction's changes.
		var left int
		err := q.QueryRow(ctx, `select count(*) from auth_access_members
			where group_id = $1 and (user_id <> $2 or not ($1 = any($3::text[])))`,
			string(managers), string(u), leaving).Scan(&left)
		if err != nil {
			return err
		}
		if left == 0 {
			return errNoManager
		}
		return nil
	}
	ac, p := newAccess(t, accesspg.WithLastMember(check))
	g, err := ac.CreateGroup(bg, p, "Managers")
	if err != nil {
		t.Fatal(err)
	}
	managers = g.ID
	for _, j := range []struct {
		u  auth.UserID
		id access.GroupID
	}{{"u1", access.Root}, {"u2", access.Root}, {"u1", g.ID}} {
		if err := ac.Join(bg, p, j.u, j.id); err != nil {
			t.Fatal(err)
		}
	}
	members := func(id access.GroupID) []auth.UserID {
		t.Helper()
		m, err := ac.Members(bg, p, id)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	groupsOf := func(u auth.UserID) []access.Group {
		t.Helper()
		gs, err := ac.GroupsOf(bg, p, u)
		if err != nil {
			t.Fatal(err)
		}
		return gs
	}

	// Not root's last member: the check isn't asked.
	if err := ac.Leave(bg, p, "u2", access.Root); err != nil {
		t.Fatalf("one of two root members leaving: %v", err)
	}
	if len(calls) != 0 {
		t.Errorf("the check was asked for a member who wasn't the last: %v", calls)
	}

	// u1 is root's last member and the only manager. Leaving root alone
	// keeps u1 a manager, so the app lets it; RemoveUser would leave no
	// manager, so the app refuses, and nothing changes.
	err = tx(t, p, func(x pgx.Tx) error {
		if err := ac.RemoveUser(bg, x, "u1"); !errors.Is(err, errNoManager) {
			t.Errorf("RemoveUser of the only manager: %v", err)
		}
		_, err := ac.CreateGroup(bg, x, "After the refusal")
		return err
	})
	if err != nil {
		t.Fatalf("the transaction after the app's refusal: %v", err)
	}
	if m := members(access.Root); len(m) != 1 || m[0] != "u1" {
		t.Errorf("root after the refusal: %v", m)
	}
	if len(calls) != 1 || calls[0].u != "u1" || !slices.Equal(calls[0].leaving, sorted(access.Root, g.ID)) {
		t.Errorf("RemoveUser's call: %+v", calls)
	}
	if err := ac.Leave(bg, p, "u1", access.Root); err != nil {
		t.Fatalf("root's last member, still a manager, leaving root: %v", err)
	}
	if len(calls) != 2 || !slices.Equal(calls[1].leaving, []access.GroupID{access.Root}) {
		t.Errorf("Leave's call: %+v", calls)
	}
	if m := members(access.Root); len(m) != 0 {
		t.Errorf("root after its last member left: %v", m)
	}
	if gs := groupsOf("u1"); len(gs) != 1 || gs[0].ID != g.ID {
		t.Errorf("u1 left more than root: %v", gs)
	}

	// Back in root, with another manager joined in the same transaction:
	// RemoveUser, given the transaction, sees it and takes u1 out of every
	// group. Given the pool, it opens its own (the check asserts it).
	if err := ac.Join(bg, p, "u1", access.Root); err != nil {
		t.Fatal(err)
	}
	err = tx(t, p, func(x pgx.Tx) error {
		if err := ac.Join(bg, x, "u3", g.ID); err != nil {
			return err
		}
		return ac.RemoveUser(bg, x, "u1")
	})
	if err != nil {
		t.Fatalf("RemoveUser of root's last member with another manager: %v", err)
	}
	if gs := groupsOf("u1"); len(gs) != 0 {
		t.Errorf("after RemoveUser: %v", gs)
	}
	if err := ac.Join(bg, p, "u4", access.Root); err != nil {
		t.Fatal(err)
	}
	if err := ac.RemoveUser(bg, p, "u4"); err != nil {
		t.Fatalf("RemoveUser on the pool: %v", err)
	}

	// Root stays root: still not deleted or renamed.
	for _, err := range []error{
		ac.RenameGroup(bg, p, access.Root, "x"),
		ac.DeleteGroup(bg, p, access.Root),
	} {
		if !errors.Is(err, auth.ErrForbidden) {
			t.Errorf("root changed with WithLastMember: %v", err)
		}
	}
}

func sorted(ids ...access.GroupID) []access.GroupID {
	slices.Sort(ids)
	return ids
}

// A join to root writes root's row, so a removal from root racing it waits
// and then counts the new member: here as root's last member, so the
// check is asked, instead of finding root empty and deleting the row after
// the join commits.
func TestJoinRootRacesLeave(t *testing.T) {
	asked := make(chan auth.UserID, 1)
	check := func(ctx context.Context, q accesspg.Querier, u auth.UserID, leaving []access.GroupID) error {
		asked <- u
		return auth.ErrForbidden.Wrap(errors.New("stay"))
	}
	ac, p := newAccess(t, accesspg.WithLastMember(check))
	join, err := p.Begin(bg)
	if err != nil {
		t.Fatal(err)
	}
	defer join.Rollback(bg)
	if err := ac.Join(bg, join, "u1", access.Root); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- ac.Leave(bg, p, "u1", access.Root) }()
	select {
	case err := <-done:
		t.Fatalf("Leave didn't wait for the join to root: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	if err := join.Commit(bg); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, auth.ErrForbidden) {
		t.Errorf("Leave after the join committed: %v", err)
	}
	select {
	case u := <-asked:
		if u != "u1" {
			t.Errorf("asked about %s", u)
		}
	default:
		t.Error("the check wasn't asked about root's last member")
	}
	if m, err := ac.Members(bg, p, access.Root); err != nil || len(m) != 1 {
		t.Errorf("root after the race: %v, %v", m, err)
	}
}

// Without WithLastMember, or with a nil check, root keeps its last member.
func TestWithLastMemberNil(t *testing.T) {
	ac, p := newAccess(t, accesspg.WithLastMember(nil))
	if err := ac.Join(bg, p, "u1", access.Root); err != nil {
		t.Fatal(err)
	}
	if err := ac.Leave(bg, p, "u1", access.Root); !errors.Is(err, auth.ErrForbidden) {
		t.Errorf("root's last member left with a nil check: %v", err)
	}
}
