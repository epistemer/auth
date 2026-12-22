// Package accesspg is auth/access with its groups, grants and memberships in
// the app's PostgreSQL, so that a change of power commits with the app's own
// data (A40, ADR 0014).
//
// Permissions are still declared with auth/access, and mean the same: a user
// holds one when a group they belong to was granted it, and root holds every
// declared one. What changes is where the groups live and who owns the
// transaction. Every method takes the Querier it runs on: the app's own
// transaction, so that a membership, its approval and its audit line commit
// or roll back together, or the pool, for a read on its own.
//
//	var PayoutApprove = access.Permission("payout.approve", "Approve payouts")
//	ac, err := accesspg.New(ctx, pool)
//	mux.Handle("POST /payouts/{id}/approve", web(a.Require(ac.Can(PayoutApprove))(approve)))
//
//	err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
//		if err := approvals.Approve(ctx, tx, proposal); err != nil {
//			return err
//		}
//		return ac.Join(ctx, tx, user, admins) // commits with the approval
//	})
//
// The tables are the app's: it applies Schema with its own migrations. A
// method that refuses (no such group, root's last member, an undeclared
// permission, an id that can't be stored) runs no failing statement, so the
// caller's transaction stays usable and the caller decides whether to roll
// it back.
package accesspg

import (
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/epistemer/errors"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/epistemer/auth"
	"github.com/epistemer/auth/access"
)

// Schema is the SQL of the three tables and the group root. The app applies
// it once, as one of its own migrations (neozp D17).
//
//go:embed schema.sql
var Schema string

// Querier is what a method runs on: the app's pgx.Tx, or a *pgxpool.Pool or
// *pgx.Conn for a statement on its own. A write of several statements opens
// its own transaction on a Querier that has Begin(ctx) (pgx.Tx, error); a
// wrapper that has neither that nor pgx.Tx's methods runs them unlocked,
// one by one, so wrap a transaction or keep Begin.
type Querier interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// ErrSchema is New's answer when the tables are missing or older than this
// version: apply Schema first.
var ErrSchema = errors.New("accesspg: the tables are missing or older than this version; apply Schema")

var (
	errUndeclared = errors.New("accesspg: a permission that wasn't declared")
	errNoGroup    = errors.New("accesspg: no such group")
	errRoot       = errors.New("accesspg: the group root can't be changed so")
	errLastRoot   = errors.New("accesspg: root's last member can't leave")
	errBadUser    = errors.New("accesspg: a user ID is empty, holds a zero byte or isn't UTF-8")
	errBadName    = errors.New("accesspg: a group name holds a zero byte or isn't UTF-8")
)

// Option configures New.
type Option func(*Access)

// WithOwner gives CanOn and CheckOn the app's answer to "who owns this", as
// access.WithOwner does.
func WithOwner(o access.Owner) Option { return func(ac *Access) { ac.owner = o } }

// LastMember is the app's own rule for root's last member, given to
// WithLastMember. Leave from root and RemoveUser call it when u is root's
// last member, and only then: on their Querier and in their transaction,
// with root's row written as for any removal from root, before anything
// changes. leaving lists the groups u is about to leave: root alone for
// Leave, every group u is in for RemoveUser. Judge the rule as it will be
// once u is out of those groups. A nil answer lets u go, leaving root
// empty; an error refuses, the method returns it unchanged, and nothing
// changes. To refuse as root's own rule does, return auth.ErrForbidden
// wrapping a reason.
type LastMember func(ctx context.Context, q Querier, u auth.UserID, leaving []access.GroupID) error

// WithLastMember is for an app that keeps somebody in charge by a rule of
// its own, checked in the same transaction (A49). Its check then decides
// whether root's last member may leave root or be removed, in place of the
// built-in refusal. Without it, root keeps its last member.
//
// The check is asked about root's last member only. Any other change that
// could break the app's rule (a member leaving another group, a withdrawn
// grant, a deleted group, root's other members being disabled by the app)
// is the app's to check on its own path. Root's lock orders removals from
// root and joins to it, nothing else, so to keep a rule across groups under
// concurrency the app runs those changes in SERIALIZABLE transactions, or
// takes its own lock in one order before every accesspg write, passing its
// pgx.Tx (not the pool), and never inside the check.
func WithLastMember(check LastMember) Option {
	return func(ac *Access) { ac.lastMember = check }
}

// Access is the package's entry point. It is safe for concurrent use.
type Access struct {
	pool       *pgxpool.Pool
	owner      access.Owner
	lastMember LastMember
}

// New returns an Access whose requirements (Can, CanOn) read through pool.
// It checks that Schema was applied, returning ErrSchema if not, and makes
// the group root if it isn't there.
func New(ctx context.Context, pool *pgxpool.Pool, opts ...Option) (*Access, error) {
	if pool == nil {
		return nil, errors.New("accesspg: New needs a pool")
	}
	ac := &Access{pool: pool}
	for _, o := range opts {
		if o != nil {
			o(ac)
		}
	}
	for _, probe := range []string{
		"select id, name, created from auth_access_groups limit 0",
		"select group_id, perm from auth_access_grants limit 0",
		"select group_id, user_id from auth_access_members limit 0",
	} {
		if _, err := pool.Exec(ctx, probe); err != nil {
			var pe *pgconn.PgError
			if errors.As(err, &pe) && (pe.Code == "42P01" || pe.Code == "42703") {
				return nil, fmt.Errorf("%w (%s)", ErrSchema, pe.Message)
			}
			return nil, fmt.Errorf("accesspg: %w", err)
		}
	}
	if _, err := pool.Exec(ctx, "insert into auth_access_groups (id, name) values ($1, 'Root') on conflict do nothing", string(access.Root)); err != nil {
		return nil, fmt.Errorf("accesspg: %w", err)
	}
	return ac, nil
}

// storable reports whether s can be a parameter: PostgreSQL's text holds no
// zero byte and only UTF-8, and a statement that fails on either would abort
// the caller's transaction.
func storable(s string) bool { return utf8.ValidString(s) && !strings.ContainsRune(s, 0) }

// declared reports whether p is the handle access.Permission returned for
// its key: no other handle grants, withdraws or passes anything.
func declared(p *access.Perm) bool { return p != nil && access.Lookup(p.Key()) == p }

// requirement is Can(p): a session, p's level, then p.
type requirement struct {
	ac *Access
	p  *access.Perm
}

// RequiredLevel names the permission's level to auth.Require; a handle that
// wasn't declared is held to Verified.
func (r requirement) RequiredLevel() auth.Level {
	if !declared(r.p) {
		return auth.Verified
	}
	return r.p.Level()
}

func (r requirement) Check(ctx context.Context, s *auth.Session) error {
	if s == nil {
		return auth.ErrNoSession
	}
	if err := r.RequiredLevel().Check(ctx, s); err != nil {
		return err
	}
	return r.ac.Check(ctx, r.ac.pool, s.User, r.p)
}

// Can is a Requirement: a session, the level p declares, and p, read through
// the pool. It returns ErrNoSession, ErrNotVerified or ErrForbidden.
func (ac *Access) Can(p *access.Perm) auth.Requirement {
	if ac == nil || p == nil {
		panic("accesspg: Can with a nil Access or permission")
	}
	return requirement{ac, p}
}

// Pooled is the Access as an app's guard asks it, outside any transaction of
// the app's: Can as Access.Can, and Check through the pool New was given.
// It has the method set of auth/access's *Access for those two, so a guard
// written for either takes it, as handlers/authguard does (A48).
type Pooled struct{ ac *Access }

// Pooled returns the Access reading through its pool.
func (ac *Access) Pooled() Pooled {
	if ac == nil {
		panic("accesspg: Pooled on a nil Access")
	}
	return Pooled{ac}
}

// Can is Access.Can.
func (p Pooled) Can(perm *access.Perm) auth.Requirement { return p.ac.Can(perm) }

// Check is Access.Check through the pool: nil, ErrForbidden, or the
// database's own error (a pool or context failure), never nil for one. A
// guard treats an error that is not ErrForbidden as the store being
// unavailable, so a caller must not turn it into either answer.
func (p Pooled) Check(ctx context.Context, id auth.UserID, perm *access.Perm) error {
	if p.ac == nil {
		panic("accesspg: the zero Pooled; get one from Access.Pooled")
	}
	return p.ac.Check(ctx, p.ac.pool, id, perm)
}

// scopedRequirement is CanOn(p, res).
type scopedRequirement struct {
	requirement
	res auth.Resource
}

func (r scopedRequirement) Check(ctx context.Context, s *auth.Session) error {
	if s == nil {
		return auth.ErrNoSession
	}
	if err := r.RequiredLevel().Check(ctx, s); err != nil {
		return err
	}
	return r.ac.CheckOn(ctx, r.ac.pool, s.User, r.p, r.res)
}

// CanOn is Can for a thing, as access.CanOn is: it also asks, for a scoped
// permission, that the Owner func names the session's user. It panics when
// p is scoped to another kind than res.Kind, or New was given no WithOwner.
func (ac *Access) CanOn(p *access.Perm, res auth.Resource) auth.Requirement {
	if ac == nil || p == nil {
		panic("accesspg: CanOn with a nil Access or permission")
	}
	ac.checkScope(p, res)
	return scopedRequirement{requirement{ac, p}, res}
}

func (ac *Access) checkScope(p *access.Perm, res auth.Resource) {
	if p.Kind() == "" {
		return
	}
	if res.Kind != p.Kind() {
		panic(fmt.Sprintf("accesspg: %s is scoped to %q, not %q", p.Key(), p.Kind(), res.Kind))
	}
	if ac.owner == nil {
		panic("accesspg: a scoped permission needs accesspg.WithOwner")
	}
}

// Check reports whether a user holds p, as q sees the tables: nil, or
// ErrForbidden. In the app's transaction it sees that transaction's own
// changes. Only the permission is checked, not a session.
func (ac *Access) Check(ctx context.Context, q Querier, id auth.UserID, p *access.Perm) error {
	if !declared(p) || id == "" || !storable(string(id)) || !storable(p.Key()) {
		return auth.ErrForbidden
	}
	var held bool
	err := q.QueryRow(ctx, `select exists (select 1 from auth_access_members m
		where m.user_id = $1 and (m.group_id = $2 or exists (select 1 from auth_access_grants g
			where g.group_id = m.group_id and g.perm = $3)))`, string(id), string(access.Root), p.Key()).Scan(&held)
	if err != nil {
		return err
	}
	if !held {
		return auth.ErrForbidden
	}
	return nil
}

// CheckOn is Check for a thing: the user holds p and, when p is scoped, owns
// res, as access.CheckOn says. ErrForbidden when either fails; an Owner
// func's error is returned as it is.
func (ac *Access) CheckOn(ctx context.Context, q Querier, id auth.UserID, p *access.Perm, res auth.Resource) error {
	if ac == nil || p == nil {
		panic("accesspg: CheckOn with a nil Access or permission")
	}
	ac.checkScope(p, res)
	if err := ac.Check(ctx, q, id, p); err != nil {
		return err
	}
	if p.Kind() == "" {
		return nil
	}
	if !validResourceID(res.ID) {
		return auth.ErrForbidden
	}
	owner, err := ac.owner(ctx, res.Kind, res.ID)
	if err != nil {
		return err
	}
	if owner == "" || owner != id {
		return auth.ErrForbidden
	}
	return nil
}

// validResourceID is access's guard: empty, longer than 256 bytes, not UTF-8
// or holding a control character is refused.
func validResourceID(id string) bool {
	if id == "" || len(id) > 256 || !utf8.ValidString(id) {
		return false
	}
	for _, r := range id {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// lockGroup takes a share of the group's row, so that it can't be deleted
// until q's transaction ends, and reports whether it exists.
func lockGroup(ctx context.Context, q Querier, id access.GroupID) (bool, error) {
	if !storable(string(id)) {
		return false, nil
	}
	var one int
	err := q.QueryRow(ctx, "select 1 from auth_access_groups where id = $1 for key share", string(id)).Scan(&one)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// groupExists reports whether the group exists, taking no lock, for the
// reads, which may run in a read-only transaction.
func groupExists(ctx context.Context, q Querier, id access.GroupID) (bool, error) {
	if !storable(string(id)) {
		return false, nil
	}
	var ok bool
	err := q.QueryRow(ctx, "select exists (select 1 from auth_access_groups where id = $1)", string(id)).Scan(&ok)
	return ok, err
}

// lockRoot makes removals from root one at a time. It writes root's row,
// rather than only locking it, so that under repeatable read a second
// removal that raced this one fails with a serialization error instead of
// counting members from a snapshot taken before the first committed.
func lockRoot(ctx context.Context, q Querier) error {
	_, err := q.Exec(ctx, "update auth_access_groups set name = name where id = $1", string(access.Root))
	return err
}

// beginner is a Querier that can open a transaction: a pool or a connection.
// pgx.Tx is one too, but it is already a transaction.
type beginner interface {
	Begin(ctx context.Context) (pgx.Tx, error)
}

// write runs fn in q when q is a transaction, and otherwise in a transaction
// of its own on q, so that a write of several statements (a lock, then the
// change) holds its lock to the end whatever q the caller passed.
func write(ctx context.Context, q Querier, fn func(Querier) error) error {
	if _, ok := q.(pgx.Tx); ok {
		return fn(q)
	}
	if b, ok := q.(beginner); ok {
		return pgx.BeginFunc(ctx, b, func(tx pgx.Tx) error { return fn(tx) })
	}
	return fn(q)
}

// newID is a group's ID. crypto/rand's Read never fails: since Go 1.24 it
// crashes the program rather than return less than it was asked for.
func newID() string {
	b := make([]byte, 16)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// CreateGroup makes a group.
func (ac *Access) CreateGroup(ctx context.Context, q Querier, name string) (access.Group, error) {
	if !storable(name) {
		return access.Group{}, errBadName
	}
	g := access.Group{ID: access.GroupID(newID()), Name: name}
	_, err := q.Exec(ctx, "insert into auth_access_groups (id, name) values ($1, $2)", string(g.ID), name)
	if err != nil {
		return access.Group{}, err
	}
	return g, nil
}

// RenameGroup renames a group; root can't be renamed.
func (ac *Access) RenameGroup(ctx context.Context, q Querier, id access.GroupID, name string) error {
	if id == access.Root {
		return auth.ErrForbidden.Wrap(errRoot)
	}
	if !storable(name) {
		return errBadName
	}
	if !storable(string(id)) {
		return errNoGroup
	}
	tag, err := q.Exec(ctx, "update auth_access_groups set name = $2 where id = $1", string(id), name)
	if err == nil && tag.RowsAffected() == 0 {
		err = errNoGroup
	}
	return err
}

// DeleteGroup removes a group, its grants and its memberships; root can't be
// deleted.
func (ac *Access) DeleteGroup(ctx context.Context, q Querier, id access.GroupID) error {
	if id == access.Root {
		return auth.ErrForbidden.Wrap(errRoot)
	}
	if !storable(string(id)) {
		return errNoGroup
	}
	tag, err := q.Exec(ctx, "delete from auth_access_groups where id = $1", string(id))
	if err == nil && tag.RowsAffected() == 0 {
		err = errNoGroup
	}
	return err
}

// Grant gives a group a permission.
func (ac *Access) Grant(ctx context.Context, q Querier, id access.GroupID, p *access.Perm) error {
	if !declared(p) || !storable(p.Key()) {
		return errUndeclared
	}
	return write(ctx, q, func(q Querier) error {
		if ok, err := lockGroup(ctx, q, id); err != nil || !ok {
			return orNoGroup(err)
		}
		_, err := q.Exec(ctx, "insert into auth_access_grants (group_id, perm) values ($1, $2) on conflict do nothing", string(id), p.Key())
		return err
	})
}

// Withdraw takes a permission back from a group.
func (ac *Access) Withdraw(ctx context.Context, q Querier, id access.GroupID, p *access.Perm) error {
	if !declared(p) || !storable(p.Key()) {
		return errUndeclared
	}
	return write(ctx, q, func(q Querier) error {
		if ok, err := lockGroup(ctx, q, id); err != nil || !ok {
			return orNoGroup(err)
		}
		_, err := q.Exec(ctx, "delete from auth_access_grants where group_id = $1 and perm = $2", string(id), p.Key())
		return err
	})
}

func orNoGroup(err error) error {
	if err != nil {
		return err
	}
	return errNoGroup
}

// Join adds a user to a group.
func (ac *Access) Join(ctx context.Context, q Querier, u auth.UserID, id access.GroupID) error {
	if u == "" || !storable(string(u)) {
		return errBadUser
	}
	return write(ctx, q, func(q Querier) error {
		if id == access.Root {
			// Write root's row as a removal from root does, so that a
			// removal racing this join counts the new member once it
			// commits, rather than missing it and deleting it after.
			if err := lockRoot(ctx, q); err != nil {
				return err
			}
		}
		if ok, err := lockGroup(ctx, q, id); err != nil || !ok {
			return orNoGroup(err)
		}
		_, err := q.Exec(ctx, "insert into auth_access_members (group_id, user_id) values ($1, $2) on conflict do nothing", string(id), string(u))
		return err
	})
}

// Leave takes a user out of a group; root's last member can't leave, unless
// the app's WithLastMember check lets them.
func (ac *Access) Leave(ctx context.Context, q Querier, u auth.UserID, id access.GroupID) error {
	return write(ctx, q, func(q Querier) error {
		if ok, err := lockGroup(ctx, q, id); err != nil || !ok {
			return orNoGroup(err)
		}
		if u == "" || !storable(string(u)) {
			return nil // no such member
		}
		if id == access.Root {
			if err := ac.keepARoot(ctx, q, u, false); err != nil {
				return err
			}
		}
		_, err := q.Exec(ctx, "delete from auth_access_members where group_id = $1 and user_id = $2", string(id), string(u))
		return err
	})
}

// keepARoot refuses to take u out of root when u is its last member, or
// asks the app's WithLastMember check then; everyGroup says u leaves every
// group (RemoveUser), not root alone (Leave). It holds root's lock until q's
// transaction ends, the check included.
func (ac *Access) keepARoot(ctx context.Context, q Querier, u auth.UserID, everyGroup bool) error {
	if err := lockRoot(ctx, q); err != nil {
		return err
	}
	var members int
	var member bool
	err := q.QueryRow(ctx, `select count(*), coalesce(bool_or(user_id = $2), false)
		from auth_access_members where group_id = $1`, string(access.Root), string(u)).Scan(&members, &member)
	if err != nil {
		return err
	}
	if !member || members != 1 {
		return nil
	}
	if ac.lastMember != nil {
		leaving := []access.GroupID{access.Root}
		if everyGroup {
			rows, err := q.Query(ctx, "select group_id from auth_access_members where user_id = $1", string(u))
			if err != nil {
				return err
			}
			if leaving, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (access.GroupID, error) {
				var id string
				err := r.Scan(&id)
				return access.GroupID(id), err
			}); err != nil {
				return err
			}
			// Sorted in Go, by bytes, as the reads sort: the database's
			// collation may order them otherwise.
			slices.Sort(leaving)
		}
		return ac.lastMember(ctx, q, u, leaving)
	}
	return auth.ErrForbidden.Wrap(errLastRoot)
}

// RemoveUser takes a user out of every group, as one change: if they are
// root's last member, nothing changes, unless the app's WithLastMember
// check lets them go. Call it before auth's DeleteUser.
func (ac *Access) RemoveUser(ctx context.Context, q Querier, u auth.UserID) error {
	if u == "" || !storable(string(u)) {
		return nil
	}
	return write(ctx, q, func(q Querier) error {
		if err := ac.keepARoot(ctx, q, u, true); err != nil {
			return err
		}
		_, err := q.Exec(ctx, "delete from auth_access_members where user_id = $1", string(u))
		return err
	})
}

func scanGroups(rows pgx.Rows, err error) ([]access.Group, error) {
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (access.Group, error) {
		var id, name string
		err := r.Scan(&id, &name)
		return access.Group{ID: access.GroupID(id), Name: name}, err
	})
	slices.SortFunc(out, func(a, c access.Group) int {
		if n := strings.Compare(a.Name, c.Name); n != 0 {
			return n
		}
		return strings.Compare(string(a.ID), string(c.ID))
	})
	return out, err
}

// Groups returns every group, by name.
func (ac *Access) Groups(ctx context.Context, q Querier) ([]access.Group, error) {
	return scanGroups(q.Query(ctx, "select id, name from auth_access_groups"))
}

// GroupsOf returns the groups a user belongs to, by name.
func (ac *Access) GroupsOf(ctx context.Context, q Querier, u auth.UserID) ([]access.Group, error) {
	if !storable(string(u)) {
		return nil, nil
	}
	return scanGroups(q.Query(ctx, `select g.id, g.name from auth_access_groups g
		join auth_access_members m on m.group_id = g.id where m.user_id = $1`, string(u)))
}

func scanStrings(rows pgx.Rows, err error) ([]string, error) {
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	slices.Sort(out)
	return out, err
}

// Members returns a group's members.
func (ac *Access) Members(ctx context.Context, q Querier, id access.GroupID) ([]auth.UserID, error) {
	if ok, err := groupExists(ctx, q, id); err != nil || !ok {
		return nil, orNoGroup(err)
	}
	ids, err := scanStrings(q.Query(ctx, "select user_id from auth_access_members where group_id = $1", string(id)))
	out := make([]auth.UserID, len(ids))
	for i, s := range ids {
		out[i] = auth.UserID(s)
	}
	return out, err
}

// Granted returns the declared permissions a group was granted: for root,
// every declared one. Grants of keys no longer declared are left out; Stale
// lists them.
func (ac *Access) Granted(ctx context.Context, q Querier, id access.GroupID) ([]*access.Perm, error) {
	if ok, err := groupExists(ctx, q, id); err != nil || !ok {
		return nil, orNoGroup(err)
	}
	if id == access.Root {
		return access.Permissions(), nil
	}
	keys, err := scanStrings(q.Query(ctx, "select perm from auth_access_grants where group_id = $1", string(id)))
	var out []*access.Perm
	for _, k := range keys {
		if p := access.Lookup(k); p != nil {
			out = append(out, p)
		}
	}
	return out, err
}

// Stale returns the granted keys no longer declared, sorted. The package
// never deletes them.
func (ac *Access) Stale(ctx context.Context, q Querier) ([]string, error) {
	keys, err := scanStrings(q.Query(ctx, "select distinct perm from auth_access_grants"))
	var out []string
	for _, k := range keys {
		if access.Lookup(k) == nil {
			out = append(out, k)
		}
	}
	return out, err
}
