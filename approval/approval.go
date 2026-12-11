// Package approval is auth's second approval: one person proposes an action,
// a different person approves or rejects it, and only an approval lets the
// app carry it out (interface §4.15, §5.17, amendment A39).
//
//	approvals := approval.New()
//	id, err := approvals.Propose(ctx, tx, approval.Proposal{
//		Action:  "pricing.publish",
//		Subject: approval.Subject{Type: "price_list", ID: "42"},
//		Data:    payload, // what the action needs when it is carried out
//		By:      approval.Actor{Kind: "staff", ID: "7"},
//	})
//	// later, in another request and another transaction:
//	p, err := approvals.Approve(ctx, tx, id, approval.Actor{Kind: "staff", ID: "9"})
//	// carry p out in tx; an error rolls the approval back with it
//
// Every method runs in the app's own PostgreSQL transaction, which it is
// given as a pgx.Tx. An approval, the change it lets through and its line in
// the app's audit trail (through a Recorder) commit together or not at all.
//
// The package keeps the proposals and enforces one rule: whoever approves
// is never whoever proposed. Which actions need a second person, who may
// approve them, and whether an approver must have proved who they are
// recently (auth's step-up) stay the app's: it checks them before calling
// Approve, in the same transaction.
//
// The table is the app's: Schema is the SQL for one of its migrations.
package approval

import (
	"context"
	_ "embed"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/epistemer/errors"
	"github.com/jackc/pgx/v5"
)

// Schema creates the table, its indexes and the trigger that keeps a
// decision final. Copy it into one of the app's migrations.
//
//go:embed schema.sql
var Schema string

// The errors people see.
var (
	// ErrSamePerson refuses an approval by the person who proposed.
	ErrSamePerson = errors.Key("errors.auth.approval_same_person", "someone other than the person who proposed this must approve it", errors.Forbidden)
	// ErrNotWaiting answers for a proposal that doesn't exist or is already
	// approved, rejected or withdrawn.
	ErrNotWaiting = errors.Key("errors.auth.approval_not_waiting", "this proposal is no longer waiting for a decision", errors.Conflict)
	// ErrReason refuses a reason that is too long or not text.
	ErrReason = errors.Key("errors.auth.approval_reason", "give a reason of up to 1000 characters", errors.Invalid)
)

const (
	maxName   = 200 // bytes of an action, a kind, a type or an id
	maxReason = 1000
	maxOpen   = 1000
)

// Writes take the app's transaction, a pgx.Tx, so a proposal or a decision
// can't be made outside the transaction that carries the action out. Reads
// take a Querier: the transaction, or a pool, a connection or sqlc's DBTX.
type Querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// Recorder hears each proposal and decision, in the same transaction, so the
// app can write it to its audit trail (neozp ADR 0003). An error from it
// fails the call, and the app's transaction rolls back with it.
type Recorder interface {
	Record(ctx context.Context, tx pgx.Tx, e Event) error
}

// EventKind is what happened to a proposal. Its text is the action an audit
// trail records.
type EventKind string

// The kinds of event.
const (
	Proposed  EventKind = "approval.propose"
	Approved  EventKind = "approval.approve"
	Rejected  EventKind = "approval.reject"
	Withdrawn EventKind = "approval.withdraw" // rejected by whoever proposed
)

// Event is one proposal or decision, for a Recorder.
type Event struct {
	Kind     EventKind
	Proposal Proposal // as proposed, with its id
	By       Actor    // who proposed or decided
	Reason   string   // a rejection's or withdrawal's
	At       time.Time
}

// Actor is who proposes or decides: a kind the app chooses ("staff",
// "merchant", "job") and an id within it. Two actors are the same person
// when both parts are equal.
type Actor struct {
	Kind string
	ID   string
}

// Subject is what a proposal is about: a type the app chooses and an id.
type Subject struct {
	Type string
	ID   string
}

// Proposal is an action waiting for a second person.
type Proposal struct {
	ID      int64 // set by Propose
	Action  string
	Subject Subject
	Data    []byte // what the action needs when it is carried out
	By      Actor
	At      time.Time // set by Propose
}

// Proposals keeps proposals in the app's database.
type Proposals struct {
	now      func() time.Time
	recorder Recorder
}

// Option configures New.
type Option func(*Proposals)

// WithClock sets the clock that stamps proposals and decisions; the default
// is time.Now.
func WithClock(now func() time.Time) Option {
	return func(s *Proposals) { s.now = now }
}

// WithRecorder hands each proposal and decision to r, in the same
// transaction; the default records nothing.
func WithRecorder(r Recorder) Option {
	return func(s *Proposals) { s.recorder = r }
}

// New returns the proposals. It holds no connection: each call is given the
// app's transaction.
func New(opts ...Option) *Proposals {
	s := &Proposals{now: time.Now}
	for _, o := range opts {
		o(s)
	}
	return s
}

// Propose records an action waiting for a second person and returns its id.
func (s *Proposals) Propose(ctx context.Context, tx pgx.Tx, p Proposal) (int64, error) {
	switch {
	case !name(p.Action):
		return 0, errors.New("approval: Propose needs an action of 1 to 200 bytes of text")
	case !name(p.Subject.Type) || !id(p.Subject.ID):
		return 0, errors.New("approval: Propose needs a subject type of 1 to 200 bytes and an id of up to 200")
	case !actor(p.By):
		return 0, errors.New("approval: Propose needs who proposes: a kind and an id of 1 to 200 bytes")
	}
	p.At = s.now()
	err := tx.QueryRow(ctx, `insert into approval_proposals
		(action, subject_type, subject_id, data, by_kind, by_id, at)
		values ($1, $2, $3, $4, $5, $6, $7) returning id`,
		p.Action, p.Subject.Type, p.Subject.ID, p.Data, p.By.Kind, p.By.ID, p.At).Scan(&p.ID)
	if err != nil {
		return 0, fmt.Errorf("approval: propose: %w", err)
	}
	if err := s.record(ctx, tx, Event{Kind: Proposed, Proposal: p, By: p.By, At: p.At}); err != nil {
		return 0, err
	}
	return p.ID, nil
}

// Approve closes a waiting proposal in favour and returns it, so the app
// carries it out in the same transaction. It refuses the person who
// proposed (ErrSamePerson), and a proposal that isn't waiting
// (ErrNotWaiting). If the app then can't carry the action out, or finds it
// isn't one this call may approve, it returns an error and rolls the
// transaction back, and the proposal is still waiting.
func (s *Proposals) Approve(ctx context.Context, tx pgx.Tx, id int64, by Actor) (Proposal, error) {
	return s.close(ctx, tx, id, by, true, "")
}

// Reject closes a waiting proposal against it, with a reason that may be
// empty, and returns it. The person who proposed may reject their own:
// that is withdrawing it.
func (s *Proposals) Reject(ctx context.Context, tx pgx.Tx, id int64, by Actor, reason string) (Proposal, error) {
	if utf8.RuneCountInString(reason) > maxReason || !text(reason, true) {
		return Proposal{}, ErrReason
	}
	return s.close(ctx, tx, id, by, false, reason)
}

func (s *Proposals) close(ctx context.Context, tx pgx.Tx, id int64, by Actor, approved bool, reason string) (Proposal, error) {
	if !actor(by) {
		return Proposal{}, errors.New("approval: a decision needs who decides")
	}
	p, err := scan(tx.QueryRow(ctx, "select "+columns+` from approval_proposals
		where id = $1 and closed_at is null for update`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return Proposal{}, ErrNotWaiting
	}
	if err != nil {
		return Proposal{}, fmt.Errorf("approval: read proposal: %w", err)
	}
	if approved && p.By == by {
		return Proposal{}, ErrSamePerson
	}
	at := s.now()
	_, err = tx.Exec(ctx, `update approval_proposals
		set closed_at = $2, approved = $3, closed_kind = $4, closed_id = $5, reason = $6
		where id = $1`, id, at, approved, by.Kind, by.ID, reason)
	if err != nil {
		return Proposal{}, fmt.Errorf("approval: close proposal: %w", err)
	}
	kind := Approved
	switch {
	case !approved && p.By == by:
		kind = Withdrawn
	case !approved:
		kind = Rejected
	}
	if err := s.record(ctx, tx, Event{Kind: kind, Proposal: p, By: by, Reason: reason, At: at}); err != nil {
		return Proposal{}, err
	}
	return p, nil
}

func (s *Proposals) record(ctx context.Context, tx pgx.Tx, e Event) error {
	if s.recorder == nil {
		return nil
	}
	if err := s.recorder.Record(ctx, tx, e); err != nil {
		return fmt.Errorf("approval: record %s: %w", e.Kind, err)
	}
	return nil
}

// Waiting returns the open proposals about a subject, oldest first, so an
// app can refuse a second proposal for the same thing.
func (s *Proposals) Waiting(ctx context.Context, q Querier, subject Subject) ([]Proposal, error) {
	return list(ctx, q, "select "+columns+` from approval_proposals
		where subject_type = $1 and subject_id = $2 and closed_at is null order by id`,
		subject.Type, subject.ID)
}

// Open returns up to limit open proposals, oldest first, leaving out those
// that except proposed: what a person could be asked to decide. limit is 1
// to 1000.
func (s *Proposals) Open(ctx context.Context, q Querier, except Actor, limit int) ([]Proposal, error) {
	if limit < 1 || limit > maxOpen {
		return nil, errors.New("approval: Open takes a limit of 1 to 1000")
	}
	return list(ctx, q, "select "+columns+` from approval_proposals
		where closed_at is null and (by_kind, by_id) is distinct from ($1, $2)
		order by at, id limit $3`, except.Kind, except.ID, limit)
}

const columns = "id, action, subject_type, subject_id, data, by_kind, by_id, at"

func scan(row pgx.Row) (p Proposal, err error) {
	err = row.Scan(&p.ID, &p.Action, &p.Subject.Type, &p.Subject.ID, &p.Data, &p.By.Kind, &p.By.ID, &p.At)
	return p, err
}

func list(ctx context.Context, q Querier, sql string, args ...any) ([]Proposal, error) {
	rows, err := q.Query(ctx, sql, args...)
	if err != nil {
		return nil, fmt.Errorf("approval: list proposals: %w", err)
	}
	defer rows.Close()
	var out []Proposal
	for rows.Next() {
		p, err := scan(rows)
		if err != nil {
			return nil, fmt.Errorf("approval: list proposals: %w", err)
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("approval: list proposals: %w", err)
	}
	return out, nil
}

// actor is someone: a kind and an id, neither empty, so an app that lost
// who is asking can't decide as no one.
func actor(a Actor) bool { return name(a.Kind) && name(a.ID) }

func name(s string) bool { return s != "" && len(s) <= maxName && text(s, false) }

func id(s string) bool { return len(s) <= maxName && text(s, false) }

// text is UTF-8 with no control character (Unicode's Cc: C0, DEL and C1);
// a reason may also break lines and hold tabs.
func text(s string, lines bool) bool {
	if !utf8.ValidString(s) {
		return false
	}
	return !strings.ContainsFunc(s, func(r rune) bool {
		if lines && (r == '\n' || r == '\t') {
			return false
		}
		return unicode.IsControl(r)
	})
}
