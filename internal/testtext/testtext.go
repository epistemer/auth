// Package testtext makes text in Arabic letters for tests, so that no test
// holds a translation that somebody wrote.
package testtext

import (
	"strings"
	"unicode"
)

// Arabic returns text with each Latin letter replaced by an Arabic one: the
// same text always gives the same result, and different texts different ones.
// Formatting verbs stay as they are, and so does everything that isn't a Latin
// letter. The result means nothing. It stands for the translation of what the
// text says: written right to left, two bytes to a letter.
func Arabic(text string) string {
	var out strings.Builder
	verb := false // between a percent sign and its verb's letter
	for _, r := range text {
		switch lower := unicode.ToLower(r); {
		case r == '%':
			verb = !verb
		case lower >= 'a' && lower <= 'z':
			if !verb {
				r = letters[lower-'a']
			}
			verb = false
		case !strings.ContainsRune("0123456789.[]+-#", r):
			verb = false
		}
		out.WriteRune(r)
	}
	return out.String()
}

// Digits returns text with each ASCII digit replaced by the Arabic-Indic one.
func Digits(text string) string {
	return strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' {
			return digits[r-'0']
		}
		return r
	}, text)
}

var (
	letters = first(26, unicode.IsLetter)
	digits  = first(10, unicode.IsDigit)
)

// first returns the first n characters of the Arabic block that is accepts.
func first(n int, is func(rune) bool) []rune {
	block := unicode.Arabic.R16
	var out []rune
	for r := rune(block[0].Lo); len(out) < n && r <= rune(block[len(block)-1].Hi); r++ {
		if is(r) {
			out = append(out, r)
		}
	}
	return out
}
