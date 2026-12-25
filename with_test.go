package auth

import (
	"context"
	"errors"
	"testing"
)

// held is a Sender that keeps messages until its transaction commits, as an
// app's own would.
type held struct {
	next Sender
	all  []Message
}

func (h *held) Send(_ context.Context, m Message) error { h.all = append(h.all, m); return nil }

func (h *held) commit(ctx context.Context) error {
	var errs []error
	for _, m := range h.all {
		errs = append(errs, h.next.Send(ctx, m))
	}
	return errors.Join(errs...)
}

// §4.2, A53: calls made With a Directory and a Sender use those, on the same
// store, and the Auth they were made from keeps its own.
func TestWith(t *testing.T) {
	k := newKit(t)
	k.addUser(t, "sara", User{ID: "u1", Name: "sara"}, goodPassword, saraMail)

	// omar is made in a transaction: only its own reads see him.
	const mail = "omar@shop.example"
	inTx := &directory{users: map[string]User{"omar": {ID: "u2", Name: "omar"}}, addrs: map[UserID]map[Channel]string{"u2": {ChannelEmail: mail}}}
	out := &held{next: k.out}
	in := k.With(inTx, out)
	if err := in.SetPassword(k.ctx, "u2", goodPassword); err != nil {
		t.Fatal(err)
	}
	f, err := in.Recover(k.ctx, "omar")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := in.Challenge(k.ctx, f.Token, MethodEmailLink); err != nil {
		t.Fatal(err)
	}
	k.out.mu.Lock()
	for _, m := range k.out.sent {
		if m.To == mail {
			t.Errorf("sent before the commit: %+v", m)
		}
	}
	k.out.mu.Unlock()
	if len(out.all) == 0 {
		t.Fatal("the transaction's Sender got nothing")
	}

	// It commits: the first Auth finds him, and the link and password hold.
	if err := out.commit(k.ctx); err != nil {
		t.Fatal(err)
	}
	k.dir.mu.Lock()
	k.dir.users["omar"], k.dir.addrs["u2"] = inTx.users["omar"], inTx.addrs["u2"]
	k.dir.mu.Unlock()
	if f, err := k.Follow(k.ctx, k.lastMessage(t, mail).Token); err != nil || !f.Ready {
		t.Errorf("Follow: %+v %v", f, err)
	}
	if f, err := k.signIn(t, "omar", goodPassword); err != nil {
		t.Errorf("sign-in: %+v %v", f, err)
	}

	// nil keeps what there is.
	n := len(out.all)
	same := k.With(nil, nil)
	if f, err = same.Recover(k.ctx, "sara"); err != nil {
		t.Fatal(err)
	}
	if _, err := same.Challenge(k.ctx, f.Token, MethodEmailLink); err != nil {
		t.Fatal(err)
	}
	if m := k.lastMessage(t, saraMail); m.Kind != MsgRecoveryLink || len(out.all) != n {
		t.Errorf("With(nil, nil): %+v, and %d went to the other Sender", m, len(out.all)-n)
	}
}
