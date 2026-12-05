package access_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/epistemer/errors"

	"github.com/epistemer/auth"
	"github.com/epistemer/auth/access"
	"github.com/epistemer/auth/authtest"
)

var (
	talkEdit = access.ScopedPermission("test.talk.edit", "Edit one's own talks", "talk")
	// talkList is held, not scoped: it says which page one may open.
	talkList = access.Permission("test.talk.list", "List talks")
)

// owners is an app's own data: who owns which talk.
type owners struct {
	m   map[string]auth.UserID
	err error
}

func (o *owners) owner(_ context.Context, kind, id string) (auth.UserID, error) {
	if o.err != nil {
		return "", o.err
	}
	if kind != "talk" {
		return "", errors.New("unknown kind")
	}
	return o.m[id], nil
}

// portal has sara (u1), who owns talk 3, and omar (u2), who owns talk 4,
// both in a group granted talkEdit, and the route GET /talks/{id}, whose
// handler asks ac.CanOn as an app's handler would.
func portal(t *testing.T) (*shop, *owners) {
	t.Helper()
	k := authtest.New(t, auth.WithPolicy(allowUnverified))
	o := &owners{m: map[string]auth.UserID{"3": "u1", "4": "u2"}}
	ac, err := access.New(dbOf(t, k), access.WithOwner(o.owner))
	if err != nil {
		t.Fatal(err)
	}
	s := &shop{Kit: k, ac: ac, t: t, mux: http.NewServeMux()}
	for _, u := range []struct{ login, id string }{{"sara", "u1"}, {"omar", "u2"}} {
		k.AddUser(u.login, auth.User{ID: auth.UserID(u.id), Name: u.login}, u.login+"@toyshop.example")
		if err := k.Auth.SetPassword(context.Background(), auth.UserID(u.id), pw); err != nil {
			t.Fatal(err)
		}
	}
	ctx := context.Background()
	g, err := ac.CreateGroup(ctx, "Speakers")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []*access.Perm{talkEdit, talkList} {
		if err := ac.Grant(ctx, g.ID, p); err != nil {
			t.Fatal(err)
		}
	}
	for _, u := range []auth.UserID{"u1", "u2"} {
		if err := ac.Join(ctx, u, g.ID); err != nil {
			t.Fatal(err)
		}
	}
	web := k.Auth.Load(auth.Cookie())
	s.mux.Handle("/talks/{id}", web(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		err := k.Auth.Check(r.Context(), ac.CanOn(talkEdit, auth.Resource{Kind: "talk", ID: r.PathValue("id")}))
		switch {
		case err == nil:
		case errors.Is(err, auth.ErrNoSession):
			w.WriteHeader(http.StatusUnauthorized)
		case errors.Is(err, auth.ErrForbidden):
			w.WriteHeader(http.StatusForbidden)
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	})))
	s.mux.Handle("/talks", web(k.Auth.Require(ac.Can(talkEdit))(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))))
	return s, o
}

// §5.10, A31: a user in a group granted a scoped permission acts on what
// they own and on nothing else, however the id is chosen.
func TestCanOnOwnResource(t *testing.T) {
	s, _ := portal(t)
	sara, omar := s.signIn("sara", true), s.signIn("omar", true)
	for _, c := range []struct {
		name, path string
		cookie     *http.Cookie
		want       int
	}{
		{"owner", "/talks/3", sara, http.StatusOK},
		{"the other owner", "/talks/4", omar, http.StatusOK},
		{"another speaker's talk", "/talks/4", sara, http.StatusForbidden},
		{"and the other way", "/talks/3", omar, http.StatusForbidden},
		{"a talk nobody owns", "/talks/99", sara, http.StatusForbidden},
		{"no session", "/talks/3", nil, http.StatusUnauthorized},
		// The id is the app's string: odd ones are refused, not looked up.
		{"a zero byte in the id", "/talks/3%00", sara, http.StatusForbidden},
		{"an id with a different spelling", "/talks/03", sara, http.StatusForbidden},
		// Can(p) alone, the route-level check, asks only for the grant.
		{"Can(p) on the list route", "/talks", sara, http.StatusOK},
	} {
		if got := s.get(c.path, c.cookie); got != c.want {
			t.Errorf("%s: GET %s = %d, want %d", c.name, c.path, got, c.want)
		}
	}
}

// A31: holding the grant is needed too, and root holds it without owning
// the thing: a scoped check is exact.
func TestCanOnNeedsTheGrantAndOwnership(t *testing.T) {
	s, o := portal(t)
	ctx := context.Background()
	// u3 owns talk 5 but is in no group.
	s.AddUser("tina", auth.User{ID: "u3", Name: "tina"}, "tina@toyshop.example")
	if err := s.Auth.SetPassword(ctx, "u3", pw); err != nil {
		t.Fatal(err)
	}
	o.m["5"] = "u3"
	tina := s.signIn("tina", true)
	if got := s.get("/talks/5", tina); got != http.StatusForbidden {
		t.Errorf("an owner without the grant: %d", got)
	}
	// An organiser in root holds the permission and owns nothing.
	if err := s.ac.Join(ctx, "u2", access.Root); err != nil {
		t.Fatal(err)
	}
	omar := s.signIn("omar", true)
	if got := s.get("/talks/3", omar); got != http.StatusForbidden {
		t.Errorf("root on someone else's talk: %d", got)
	}
	if got := s.get("/talks/4", omar); got != http.StatusOK {
		t.Errorf("root on its own talk: %d", got)
	}
	// Withdrawing the grant takes effect on the next request.
	gs, _ := s.ac.GroupsOf(ctx, "u1")
	for _, g := range gs {
		_ = s.ac.Withdraw(ctx, g.ID, talkEdit)
	}
	sara := s.signIn("sara", true)
	if got := s.get("/talks/3", sara); got != http.StatusForbidden {
		t.Errorf("after Withdraw: %d", got)
	}
}

// A31: an Owner's error is the app's, returned as it is and never read as
// "not the owner": an outage is a 500, not a refusal that hides it.
func TestCanOnOwnerError(t *testing.T) {
	s, o := portal(t)
	sara := s.signIn("sara", true)
	o.err = errors.New("the database is down")
	if got := s.get("/talks/3", sara); got != http.StatusInternalServerError {
		t.Errorf("an Owner error: %d", got)
	}
	err := s.ac.CheckOn(context.Background(), "u1", talkEdit, auth.Resource{Kind: "talk", ID: "3"})
	if err == nil || errors.Is(err, auth.ErrForbidden) {
		t.Errorf("CheckOn with an Owner error: %v", err)
	}
}

// A31: CheckOn is CanOn for code that isn't a request.
func TestCheckOn(t *testing.T) {
	s, _ := portal(t)
	ctx := context.Background()
	if err := s.ac.CheckOn(ctx, "u1", talkEdit, auth.Resource{Kind: "talk", ID: "3"}); err != nil {
		t.Errorf("the owner: %v", err)
	}
	if err := s.ac.CheckOn(ctx, "u1", talkEdit, auth.Resource{Kind: "talk", ID: "4"}); !errors.Is(err, auth.ErrForbidden) {
		t.Errorf("not the owner: %v", err)
	}
	if err := s.ac.CheckOn(ctx, "u1", talkEdit, auth.Resource{Kind: "talk", ID: ""}); !errors.Is(err, auth.ErrForbidden) {
		t.Errorf("an empty id: %v", err)
	}
	// A permission that isn't scoped ignores the resource.
	if err := s.ac.CheckOn(ctx, "u2", talkList, auth.Resource{Kind: "anything", ID: "x"}); err != nil {
		t.Errorf("an unscoped permission: %v", err)
	}
	if got := talkEdit.Kind(); got != "talk" {
		t.Errorf("Kind = %q", got)
	}
	if got := talkList.Kind(); got != "" {
		t.Errorf("an unscoped permission's Kind = %q", got)
	}
}

// Review of A31: the ids no Owner should be asked about are refused, and a
// mistake in CheckOn panics for a user who would be refused anyway.
func TestCheckOnIDsAndMistakes(t *testing.T) {
	s, _ := portal(t)
	ctx := context.Background()
	for name, id := range map[string]string{
		"a control character": "3\x1b", "a new line": "3\n", "invalid UTF-8": "3\xff",
		"too long": strings.Repeat("3", 257),
	} {
		if err := s.ac.CheckOn(ctx, "u1", talkEdit, auth.Resource{Kind: "talk", ID: id}); !errors.Is(err, auth.ErrForbidden) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// u3 holds nothing, so the grant check would refuse: the wrong kind
	// still panics.
	func() {
		defer func() {
			if recover() == nil {
				t.Error("CheckOn with another kind didn't panic for a user who is refused anyway")
			}
		}()
		s.ac.CheckOn(ctx, "u3", talkEdit, auth.Resource{Kind: "invoice", ID: "3"})
	}()
}

// A31: mistakes show when a route is built, not when a user is refused.
func TestCanOnMisuse(t *testing.T) {
	s, _ := portal(t)
	for name, f := range map[string]func(){
		"another kind":     func() { s.ac.CanOn(talkEdit, auth.Resource{Kind: "invoice", ID: "3"}) },
		"a nil permission": func() { s.ac.CanOn(nil, auth.Resource{Kind: "talk", ID: "3"}) },
		"no Owner": func() {
			k := authtest.New(t)
			ac, err := access.New(dbOf(t, k))
			if err != nil {
				t.Fatal(err)
			}
			ac.CanOn(talkEdit, auth.Resource{Kind: "talk", ID: "3"})
		},
		"an empty kind": func() { access.ScopedPermission("test.empty.kind", "x", "") },
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s didn't panic", name)
				}
			}()
			f()
		}()
	}
}
