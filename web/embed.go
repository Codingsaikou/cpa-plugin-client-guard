package web

import _ "embed"

// ConsoleHTML holds the Vite single-file build of the embedded Client Guard management UI.
//
//go:embed dist/index.html
var ConsoleHTML []byte
