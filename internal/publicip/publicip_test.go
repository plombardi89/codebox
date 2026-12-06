package publicip

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// resolver starts a test server answering with body.
func resolver(t *testing.T, body string) string {
	t.Helper()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, body)
	}))
	t.Cleanup(srv.Close)

	return srv.URL
}

// hangingResolver starts a test server that accepts requests and never
// answers, which is how a resolver fails when it is reachable but broken.
func hangingResolver(t *testing.T) string {
	t.Helper()

	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	t.Cleanup(srv.Close)

	return srv.URL
}

func TestDetect_ReturnsTheAddress(t *testing.T) {
	t.Parallel()

	addr, err := detect(context.Background(), ipv4Client(), []string{resolver(t, "203.0.113.7\n")}, time.Second)
	if err != nil {
		t.Fatalf("detect: %v", err)
	}

	if addr.String() != "203.0.113.7" {
		t.Errorf("addr = %s, want 203.0.113.7", addr)
	}
}

// TestDetect_FallsBackPastAHangingResolver covers the case the fallbacks
// exist for. With one deadline for all attempts, a resolver that accepted
// the connection and hung consumed the whole budget.
func TestDetect_FallsBackPastAHangingResolver(t *testing.T) {
	t.Parallel()

	urls := []string{hangingResolver(t), resolver(t, "203.0.113.7")}

	start := time.Now()

	addr, err := detect(context.Background(), ipv4Client(), urls, 100*time.Millisecond)
	if err != nil {
		t.Fatalf("detect: %v", err)
	}

	if addr.String() != "203.0.113.7" {
		t.Errorf("addr = %s, want the fallback's answer", addr)
	}

	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("took %s; the hanging resolver was not cut off", elapsed)
	}
}

// TestDetect_RejectsUnusableAnswers covers answers that would produce a
// firewall rule that can never match: the box is reached over IPv4, and a
// private or carrier-NAT address is not what the box sees.
func TestDetect_RejectsUnusableAnswers(t *testing.T) {
	t.Parallel()

	for _, body := range []string{
		"2001:db8::1",
		"192.168.1.10",
		"10.0.0.1",
		"127.0.0.1",
		"100.64.1.1",
		"169.254.1.1",
		"<html>error</html>",
	} {
		t.Run(body, func(t *testing.T) {
			t.Parallel()

			_, err := detect(context.Background(), ipv4Client(), []string{resolver(t, body)}, time.Second)
			if err == nil {
				t.Fatalf("detect accepted %q", body)
			}

			if !strings.Contains(err.Error(), "pass the CIDR explicitly") {
				t.Errorf("error = %v, want it to suggest passing the CIDR", err)
			}
		})
	}
}

func TestDetect_UnmapsIPv4MappedAddresses(t *testing.T) {
	t.Parallel()

	addr, err := detect(context.Background(), ipv4Client(), []string{resolver(t, "::ffff:203.0.113.7")}, time.Second)
	if err != nil {
		t.Fatalf("detect: %v", err)
	}

	if addr.String() != "203.0.113.7" {
		t.Errorf("addr = %s, want 203.0.113.7", addr)
	}
}

func TestDetect_StopsWhenTheContextEnds(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := detect(ctx, ipv4Client(), []string{resolver(t, "203.0.113.7")}, time.Second); err == nil {
		t.Error("detect succeeded with a cancelled context")
	}
}
