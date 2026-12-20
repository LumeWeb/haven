package host

import "fmt"

// Fixture credentials for tests only. These are not real secrets; they exist
// once, named, so no credential-shaped literal is repeated across test files.
const (
	ownerFixturePassword       = "owner-only-fixture"
	destinationFixturePassword = "new-owner-fixture"
)

func sessionBody(identifier, password string) string {
	return fmt.Sprintf(`{"identifier":%q,"password":%q}`, identifier, password)
}
