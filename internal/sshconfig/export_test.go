package sshconfig

import "testing"

// SSHAccepts exposes sshAccepts to the tests.
var SSHAccepts = sshAccepts

// LockUserConfig exposes lockUserConfig to the tests.
var LockUserConfig = lockUserConfig

// SetSSHKnowsKnownHostsCommand makes WriteBoxEntry act, until t ends, as if
// the local ssh did or did not know the KnownHostsCommand keyword.
func SetSSHKnowsKnownHostsCommand(t *testing.T, known bool) {
	t.Helper()

	saved := sshKnowsKnownHostsCommand
	sshKnowsKnownHostsCommand = func() bool { return known }

	t.Cleanup(func() { sshKnowsKnownHostsCommand = saved })
}
