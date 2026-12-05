package passkey_test

import (
	"io/fs"
	"os/exec"
	"strings"
	"testing"

	"github.com/epistemer/auth/passkey"
)

// The embedded script is the contract's other half: it names the data
// attributes and JSON fields the docs promise, and stays small.
func TestScript(t *testing.T) {
	b, err := fs.ReadFile(passkey.Script, passkey.ScriptName)
	if err != nil {
		t.Fatal(err)
	}
	js := string(b)
	for _, want := range []string{
		"data-passkey-signin", "data-passkey-prove", "data-passkey-add", "data-finish",
		"data-passkey-status", "parseRequestOptionsFromJSON", "parseCreationOptionsFromJSON",
		"recovery_codes", "stale",
		`credentials: "same-origin"`,                // the session cookie travels, and only to this origin
		"X-Passkey", "u.origin !== location.origin", // a custom header, and no off-site address
	} {
		if !strings.Contains(js, want) {
			t.Errorf("the script never mentions %s", want)
		}
	}
	// A script that writes server text with innerHTML would make a reflected
	// error an XSS: it must use textContent.
	if strings.Contains(js, "innerHTML") || strings.Contains(js, "eval(") {
		t.Error("the script writes markup or evaluates text")
	}
	// Navigation goes through the same-origin check, never straight from an answer.
	if strings.Contains(js, "location.assign(next") {
		t.Error("the script navigates to an answer's address unchecked")
	}
	if len(b) > 8<<10 {
		t.Errorf("the script is %d bytes: it is meant to stay small", len(b))
	}
	entries, err := fs.ReadDir(passkey.Script, ".")
	if err != nil || len(entries) != 1 || entries[0].Name() != passkey.ScriptName {
		t.Errorf("Script holds %v (%v), want only %s", entries, err, passkey.ScriptName)
	}
}

// The script's behaviour, against a fake page, when node is installed: it
// follows an answer to a path of this site only, never makes a request to
// another site, locks against a second click, and writes errors as text.
func TestScriptBehaviour(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node isn't installed")
	}
	out, err := exec.Command(node, "testdata/script_check.js", "passkey.js").CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}
