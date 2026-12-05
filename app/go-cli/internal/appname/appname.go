// Package appname defines Shuttle's application names and their PostgreSQL spelling.
package appname

import "strings"

// Pattern matches an application name when used as a full match. It has no
// anchors so it can also match the application component of a generated name.
const Pattern = `[a-z0-9][a-z0-9-]{0,62}`

// PostgresIdentifier maps a valid application name to the unquoted name
// Shuttle uses for its managed role and database.
func PostgresIdentifier(app string) string {
	identifier := strings.ReplaceAll(app, "-", "_")
	if len(identifier) > 0 && identifier[0] >= '0' && identifier[0] <= '9' {
		identifier = "app_" + identifier
	}
	if len(identifier) > 63 {
		identifier = identifier[:63]
	}
	return identifier
}
