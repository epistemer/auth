package testtext

import (
	"fmt"
	"strings"
	"testing"
	"unicode"
)

func TestArabic(t *testing.T) {
	if Arabic("order") != Arabic("Order") || Arabic("order") == Arabic("label") {
		t.Error("a text must give one result, and another text another")
	}
	for _, r := range Arabic("the quick brown fox jumps over the lazy dog") {
		if r != ' ' && !unicode.Is(unicode.Arabic, r) {
			t.Errorf("%q isn't an Arabic letter", r)
		}
	}
	for in, want := range map[string]string{
		"%s":        "%s",
		"%[2]d":     "%[2]d",
		"%-5.2f":    "%-5.2f",
		"100%% off": "100%% " + Arabic("off"),
		"50% off":   "50% " + Arabic("off"),
		"%s by %d":  "%s " + Arabic("by") + " %d",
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
	got := Digits("no 1234567890")
	if !strings.HasPrefix(got, "no ") || len([]rune(got)) != len("no 1234567890") {
		t.Fatalf("Digits = %q", got)
	}
	for i, r := range strings.TrimPrefix(got, "no ") {
		if !unicode.IsDigit(r) || r < unicode.MaxASCII {
			t.Errorf("character %d is %q, not an Arabic-Indic digit", i, r)
		}
	}
	if unicode.IsLetter(digits[0]) || digits[9]-digits[0] != 9 {
		t.Errorf("digits = %q", string(digits))
	}
}
