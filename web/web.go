// Package web embeds the static web UI served by `p256check serve`.
package web

import "embed"

// FS holds index.html, app.js, style.css and strings.fr.js.
//
//go:embed index.html app.js style.css strings.fr.js
var FS embed.FS
