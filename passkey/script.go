package passkey

import (
	"embed"
	"io/fs"
)

//go:embed passkey.js
var scriptFS embed.FS

// Script is a file system holding one file, ScriptName: the browser script
// that makes the three WebAuthn calls a page needs, so an app writes none of
// them. Serve it, for example
//
//	mux.Handle("GET /assets/passkey/", http.StripPrefix("/assets/passkey/", http.FileServerFS(passkey.Script)))
//
// and load /assets/passkey/passkey.js with a <script src>. A button or form
// opts in with data attributes (data-passkey-signin, data-passkey-prove,
// data-passkey-add), each naming the app's own routes; the file's opening
// comment is the contract, with the JSON each route answers. The script
// changes with this module's version: serve it from the same module version
// as the Go code that answers its calls, and a long Cache-Control only with a
// version in the URL.
var Script fs.FS = scriptFS

// ScriptName is the name of the file in Script.
const ScriptName = "passkey.js"
