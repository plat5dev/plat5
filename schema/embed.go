// Package schema embeds the canonical Plat5 JSON Schema files.
package schema

import "embed"

// FS holds every *.json schema file in this directory.
//
//go:embed *.json
var FS embed.FS
