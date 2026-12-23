package access_test

import (
	"context"
	"testing"

	"github.com/epistemer/i18n"
	"github.com/epistemer/i18n/i18ntest"

	"github.com/epistemer/auth/access"
)

var (
	searchRefund = access.Permission("search_test.orders.refund", "Refund orders")
	searchExport = access.Permission("search_test.orders.export", "Export orders")
)

func TestSearch(t *testing.T) {
	tr := i18ntest.New(t, i18n.Locale{Code: "en", NativeName: "English"})
	fr := i18n.Locale{Code: "fr", NativeName: "Fran\u00e7ais"}
	if err := tr.CreateLocale(fr); err != nil {
		t.Fatal(err)
	}
	if err := tr.Set("fr", "permission.search_test.orders.refund", "Rembourser les commandes"); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	keys := func(hits []access.Hit) []string {
		var out []string
		for _, h := range hits {
			out = append(out, h.Perm.Key()+"="+h.Text)
		}
		return out
	}
	check := func(name string, ctx context.Context, q access.Query, want ...string) {
		t.Helper()
		hits, err := access.Search(ctx, tr, q)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		got := keys(hits)
		if len(got) != len(want) {
			t.Fatalf("%s: got %q, want %q", name, got, want)
		}
		for i := range got {
			if got[i] != want[i] {
				t.Fatalf("%s: got %q, want %q", name, got, want)
			}
		}
	}

	check("by text", ctx, access.Query{Text: "REFUND ORDERS"}, "search_test.orders.refund=Refund orders")
	check("by key, in key order", ctx, access.Query{Text: "search_test.orders"},
		"search_test.orders.export=Export orders", "search_test.orders.refund=Refund orders")
	check("limit", ctx, access.Query{Text: "search_test.", Limit: 1}, "search_test.orders.export=Export orders")
	frCtx := i18n.WithContext(ctx, tr, fr)
	check("in the request's locale", frCtx, access.Query{Text: "rembourser"},
		"search_test.orders.refund=Rembourser les commandes")
	check("the source text in another locale", frCtx, access.Query{Text: "refund orders"},
		"search_test.orders.refund=Rembourser les commandes")
	check("nothing", ctx, access.Query{Text: "no such permission"})

	// The hit is the declared handle itself: comparable with ==.
	hits, err := access.Search(ctx, tr, access.Query{Text: "Export orders"})
	if err != nil || len(hits) != 1 || hits[0].Perm != searchExport {
		t.Fatalf("hits = %v, %v; want the declared handle", hits, err)
	}
	_ = searchRefund
}
