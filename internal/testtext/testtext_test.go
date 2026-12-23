package testtext

import (
	"fmt"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

func TestArabic(t *testing.T) {
	if Arabic("order") != Arabic("Order") || Arabic("order") == Arabic("label") {
		t.Error("a text must give one result, and another text another")
	}
	const alphabet = "abcdefghijklmnopqrstuvwxyz"
	seen := map[rune]bool{}
	for _, r := range Arabic(alphabet) {
		if !unicode.Is(unicode.Arabic, r) || !unicode.IsLetter(r) || utf8.RuneLen(r) != 2 || seen[r] {
			t.Errorf("%q isn't an Arabic letter of its own, two bytes long", r)
		}
		seen[r] = true
	}
	if len(seen) != len(alphabet) {
		t.Errorf("%d letters, want %d", len(seen), len(alphabet))
	}
	for in, want := range map[string]string{
		"%s":             "%s",
		"%[2]d":          "%[2]d",
		"%-5.2f":         "%-5.2f",
		"%*d":            "%*d",
		"%[3]*.[2]*[1]f": "%[3]*.[2]*[1]f",
		"100%% off":      "100%% " + Arabic("off"),
		"50% off":        "50% " + Arabic("off"),
		"%s by %d":       "%s " + Arabic("by") + " %d",
		"caf\u00e9 7":    Arabic("caf") + "\u00e9 7",
	} {
		if got := Arabic(in); got != want {
			t.Errorf("Arabic(%q) = %q, want %q", in, got, want)
		}
	}
	if got, want := fmt.Sprintf(Arabic("line %d: %s"), 7, "x"), Arabic("line")+" 7: x"; got != want {
		t.Errorf("formatted = %q, want %q", got, want)
	}
}

func TestDigits(t *testing.T) {
	got, ok := strings.CutPrefix(Digits("no 0123456789"), "no ")
	if !ok || utf8.RuneCountInString(got) != 10 {
		t.Fatalf("Digits = %q", got)
	}
	// The ten digits of a script stand in order from its zero.
	zero, _ := utf8.DecodeRuneInString(got)
	if zero < rune(unicode.Arabic.R16[0].Lo) || zero >= rune(unicode.Syriac.R16[0].Lo) || unicode.IsDigit(zero-1) {
		t.Errorf("%q isn't the zero of the Arabic-Indic digits", zero)
	}
	// The block has a second run of digits, the Extended ones, after it.
	for r := rune(unicode.Arabic.R16[0].Lo); r < zero; r++ {
		if unicode.IsDigit(r) {
			t.Errorf("%q isn't the first zero of the block: %q comes before it", zero, r)
		}
	}
	want := zero
	for _, r := range got {
		if r != want || !unicode.IsDigit(r) {
			t.Errorf("%q stands where %q should", r, want)
		}
		want++
	}
}
