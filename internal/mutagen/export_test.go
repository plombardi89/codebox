package mutagen

// CreateArgsForTest exposes createArgs to the external test package, so the
// argument construction can be asserted without a mutagen binary.
func CreateArgsForTest(opts CreateOpts) []string { return createArgs(opts) }

// CheckSocketPathOn exposes checkSocketPathOn, which checks a daemon
// directory's socket path as on goos, to the tests.
var CheckSocketPathOn = checkSocketPathOn

// NoSessionsForTest exposes noSessions to the tests.
var NoSessionsForTest = noSessions
