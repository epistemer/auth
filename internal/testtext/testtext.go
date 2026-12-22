// Package testtext makes text in Arabic letters for tests, so that no test
// holds a translation that somebody wrote.
package testtext

import (
	"regexp"
	"strings"
	"unicode"
)

// verb is a formatting verb with its flags, width, precision and argument
// index, or the %% that stands for a percent sign. The space flag isn't one
// here: "50% off" is text.
var verb = regexp.MustCompile(`%[-+#0]*(?:\[\d+\])?(?:\d+|\*)?(?:\.(?:\[\d+\])?(?:\d+|\*)?)?(?:\[\d+\])?[A-Za-z%]`)

// Arabic returns text with each letter from A to Z replaced by an Arabic one.
// The same text always gives the same result, and texts that differ in more
// than their capitals give different ones. Formatting verbs and all other
// characters stay as they are. The result means nothing: it stands for the
// translation of what the text says, two bytes to a letter and written right
// to left.
func Arabic(text string) string {
	var out strings.Builder
	end := 0
	for _, v := range verb.FindAllStringIndex(text, -1) {
		out.WriteString(strings.Map(arabicLetter, text[end:v[0]]))
		out.WriteString(text[v[0]:v[1]])
		end = v[1]
	}
	out.WriteString(strings.Map(arabicLetter, text[end:]))
	return out.String()
}

func arabicLetter(r rune) rune {
	switch {
	case r >= 'a' && r <= 'z':
		return letters[r-'a']
	case r >= 'A' && r <= 'Z':
		return letters[r-'A']
	}
	return r
}

// Digits returns text with each digit from 0 to 9 replaced by the Arabic-Indic
// one.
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

// first returns the first n characters of Unicode's Arabic block that is
// accepts. The block ends where Syriac's begins.
func first(n int, is func(rune) bool) []rune {
	var out []rune
	for r := rune(unicode.Arabic.R16[0].Lo); r < rune(unicode.Syriac.R16[0].Lo) && len(out) < n; r++ {
		if is(r) {
			out = append(out, r)
		}
	}
	return out
}
