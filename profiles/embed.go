// Package profilesfs embeds the default profile YAML files so a standalone
// assessor binary resolves --profile server/workstation/cis-l1 from any
// working directory. On-disk files in --profile-dir always take precedence;
// the embedded copies are only a fallback (see internal/profiles.Load).
package profilesfs

import "embed"

//go:embed *.yaml
var FS embed.FS
