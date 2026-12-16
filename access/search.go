package access

import (
	"context"
	"strings"

	"github.com/epistemer/i18n"
)

// Query selects permissions for Search (A47).
type Query struct {
	Text  string // case-insensitive, in the key or the text in either locale; "" matches all
	Limit int    // 0 means no limit
}

// Hit is a permission Search found, with its text in the locale searched.
type Hit struct {
	Perm *Perm
	Text string
}

// Search finds declared permissions whose key or text, in ctx's locale (or
// tr's default) or the source locale, holds q.Text, in key order up to
// q.Limit (A47). It is how an admin picks a permission to grant without
// knowing its key. It returns tr.Search's error; a nil tr panics.
func Search(ctx context.Context, tr *i18n.Translator, q Query) ([]Hit, error) {
	if tr == nil {
		panic("access: Search with a nil translator")
	}
	code := i18n.Code(ctx).Code
	if code == "" {
		code = tr.Default().Code
	}
	entries, err := tr.Search(code, i18n.Query{
		Prefix:   "permission.",
		Contains: q.Text,
		Match: func(en i18n.Entry) bool {
			key, _ := strings.CutPrefix(en.Key, "permission.")
			return lookup(key) != nil
		},
		Limit: max(q.Limit, 0),
	})
	if err != nil {
		return nil, err
	}
	hits := make([]Hit, 0, len(entries))
	for _, en := range entries {
		key, _ := strings.CutPrefix(en.Key, "permission.")
		hits = append(hits, Hit{Perm: lookup(key), Text: en.Text})
	}
	return hits, nil
}
