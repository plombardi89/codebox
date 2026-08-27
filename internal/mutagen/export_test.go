package mutagen

// CreateArgsForTest exposes createArgs to the external test package, so the
// argument construction can be asserted without a mutagen binary.
func CreateArgsForTest(opts CreateOpts) []string { return createArgs(opts) }
