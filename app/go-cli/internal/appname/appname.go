// Package appname defines Shuttle's application names and their PostgreSQL spelling.
package appname

import "strings"

// Pattern matches an application name when used as a full match. It has no
// anchors so it can also match the application component of a generated name.
// An underscore is allowed: the Swarm service name is {app}_{service}, and
// the app half sometimes needs one. A hyphen stays valid.
const Pattern = `[a-z0-9][a-z0-9_-]{0,62}`

// PostgresIdentifier maps a valid application name to the unquoted name
// Shuttle uses for its managed role and database.
//
// Underscores are doubled before hyphens fold into underscores. A name that
// used only hyphens keeps its identifier (`api-core` stays `api_core`).
// A name that already contains an underscore cannot take that identifier.
func PostgresIdentifier(app string) string {
	identifier := strings.ReplaceAll(app, "_", "__")
	identifier = strings.ReplaceAll(identifier, "-", "_")
	if len(identifier) > 0 && identifier[0] >= '0' && identifier[0] <= '9' {
		identifier = "app_" + identifier
	}
	if len(identifier) > 63 {
		identifier = identifier[:63]
	}
	return identifier
}
