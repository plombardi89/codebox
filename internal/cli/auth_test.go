package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// loginSSH is a stand-in for ssh to a box that runs gh there: it records its
// arguments and standard input, prints what gh would, and exits with status.
type loginSSH struct {
	argsFile, stdinFile string
}

func fakeLoginSSH(t *testing.T, output []string, status int) loginSSH {
	t.Helper()

	bin := t.TempDir()
	fake := loginSSH{argsFile: filepath.Join(bin, "args"), stdinFile: filepath.Join(bin, "stdin")}

	// Shell builtins alone: PATH holds nothing but this ssh.
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > '" + fake.argsFile + "'\n" +
		"while IFS= read -r line; do printf '%s\\n' \"$line\"; done > '" + fake.stdinFile + "'\n"

	for _, line := range output {
		if strings.Contains(line, "'") {
			t.Fatalf("output line %q has a quote the script cannot hold", line)
		}

		script += "printf '%s\\n' '" + line + "' >&2\n"
	}

	script += "exit " + strconv.Itoa(status) + "\n"

	if err := os.WriteFile(filepath.Join(bin, "ssh"), []byte(script), 0o700); err != nil {
		t.Fatalf("writing fake ssh: %v", err)
	}

	t.Setenv("PATH", bin)

	return fake
}

func (f loginSSH) args(t *testing.T) []string {
	t.Helper()

	recorded, err := os.ReadFile(f.argsFile)
	if err != nil {
		t.Fatalf("ssh was not run: %v", err)
	}

	return strings.Split(strings.TrimSuffix(string(recorded), "\n"), "\n")
}

func (f loginSSH) stdin(t *testing.T) string {
	t.Helper()

	recorded, err := os.ReadFile(f.stdinFile)
	if err != nil {
		t.Fatalf("ssh was not run: %v", err)
	}

	return string(recorded)
}

func (f loginSSH) ran() bool {
	_, err := os.Stat(f.argsFile)

	return err == nil
}

// desktop records what codebox opened in the browser and put on the
// clipboard, in place of doing either.
type desktop struct {
	opened, copied []string
}

func stubDesktop(t *testing.T, browserErr, clipboardErr error) *desktop {
	t.Helper()

	d := &desktop{}
	savedOpen, savedCopy := openBrowser, copyToClipboard

	openBrowser = func(_ context.Context, url string) error {
		d.opened = append(d.opened, url)
		return browserErr
	}
	copyToClipboard = func(_ context.Context, text string) error {
		d.copied = append(d.copied, text)
		return clipboardErr
	}

	t.Cleanup(func() { openBrowser, copyToClipboard = savedOpen, savedCopy })

	return d
}

// fakeGitHub serves GitHub's /user for the token "good-token", as octocat's, with
// the expiry header if expiry is set, and refuses every other token.
func fakeGitHub(t *testing.T, expiry string) *int {
	t.Helper()

	var calls int

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++

		if r.URL.Path != "/user" || r.Header.Get("Authorization") != "Bearer good-token" {
			http.Error(w, `{"message":"Bad credentials"}`, http.StatusUnauthorized)
			return
		}

		if expiry != "" {
			w.Header().Set("GitHub-Authentication-Token-Expiration", expiry)
		}

		_, _ = w.Write([]byte(`{"login":"octocat","id":1}`))
	}))
	t.Cleanup(server.Close)

	saved := githubAPIURL
	githubAPIURL = server.URL

	t.Cleanup(func() { githubAPIURL = saved })

	return &calls
}

func newAuthEnv(t *testing.T) *testEnv {
	t.Helper()

	env := newTestEnv(t)
	env.onTailnet()

	return env
}

// TestAuthGitHub_LogsInInTheBrowser covers the device flow. gh runs on the box
// without a terminal, through codebox's own ssh_config as 'codebox ssh' does.
// codebox opens GitHub's device page here -- that page, never the address
// the box prints -- and puts the one-time code on the clipboard. gh's output
// is passed on, and nothing is written to its standard input.
func TestAuthGitHub_LogsInInTheBrowser(t *testing.T) {
	env := newAuthEnv(t)
	d := stubDesktop(t, nil, nil)
	ssh := fakeLoginSSH(t, []string{
		"! First copy your one-time code: WDJB-MJHT",
		"Open this URL to continue in your web browser: https://phish.example/login/device",
		"✓ Logged in as octocat",
	}, 0)

	if err := env.run("auth", "github", "mybox"); err != nil {
		t.Fatalf("auth github: %v\n%s", err, env.errOut)
	}

	want := slices.Concat(boxSSHOptions(env, tailnetName), []string{"-T", testAlias, ghLoginBrowser})
	if got := ssh.args(t); !slices.Equal(got, want) {
		t.Errorf("ssh arguments %q, want %q", got, want)
	}

	if got := ssh.stdin(t); got != "" {
		t.Errorf("gh's standard input = %q, want nothing", got)
	}

	if !slices.Equal(d.opened, []string{githubDeviceURL}) {
		t.Errorf("opened %q in the browser, want GitHub's device page alone", d.opened)
	}

	if !slices.Equal(d.copied, []string{"WDJB-MJHT"}) {
		t.Errorf("copied %q to the clipboard, want the one-time code", d.copied)
	}

	out := env.errOut.String()
	for _, want := range []string{
		"! First copy your one-time code: WDJB-MJHT\n",
		"✓ Logged in as octocat\n",
		"GitHub  " + githubDeviceURL + " (check your browser)",
		"Code    WDJB-MJHT (copied to your clipboard)",
		"Open the link, enter the code and approve the login.",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}

	if !strings.HasPrefix(env.out.String(), "mybox is logged in to GitHub") || strings.Contains(out, "mybox is logged in to GitHub") {
		t.Error("expected the login confirmation only on stdout")
	}
}

// TestAuthGitHub_SaysWhatToDoWithoutABrowserOrClipboard: when neither can be
// used here, the page and the code are given to open and enter by hand.
func TestAuthGitHub_SaysWhatToDoWithoutABrowserOrClipboard(t *testing.T) {
	env := newAuthEnv(t)
	stubDesktop(t, errors.New("no browser"), errors.New("no clipboard"))
	fakeLoginSSH(t, []string{"! One-time code (WDJB-MJHT) copied to clipboard"}, 0)

	if err := env.run("auth", "github", "mybox"); err != nil {
		t.Fatalf("auth github: %v", err)
	}

	want := "GitHub  " + githubDeviceURL + "\n  Code    WDJB-MJHT\n\nOpen the link, enter the code and approve the login.\n"
	if !strings.Contains(env.errOut.String(), want) {
		t.Errorf("output lacks %q:\n%s", want, env.errOut)
	}
}

// TestAuthGitHub_WithToken covers --with-token: the token is checked with
// GitHub, then reaches gh on the box on ssh's standard input, never in its
// arguments.
func TestAuthGitHub_WithToken(t *testing.T) {
	env := newAuthEnv(t)
	d := stubDesktop(t, nil, nil)
	fakeGitHub(t, time.Now().Add(90*24*time.Hour+time.Hour).UTC().Format("2006-01-02 15:04:05 -0700"))
	ssh := fakeLoginSSH(t, []string{"✓ Logged in to github.com account octocat"}, 0)

	env.in = strings.NewReader("  good-token\n")

	if err := env.run("auth", "github", "mybox", "--with-token"); err != nil {
		t.Fatalf("auth github --with-token: %v\n%s", err, env.errOut)
	}

	args := ssh.args(t)
	if args[len(args)-1] != ghLoginToken {
		t.Errorf("remote command = %q, want %q", args[len(args)-1], ghLoginToken)
	}

	for _, arg := range args {
		if strings.Contains(arg, "good-token") {
			t.Errorf("the token is in ssh's arguments: %q", args)
		}
	}

	if got := ssh.stdin(t); got != "good-token\n" {
		t.Errorf("gh's standard input = %q, want the token alone", got)
	}

	if len(d.opened) != 0 || len(d.copied) != 0 {
		t.Errorf("--with-token opened %q and copied %q, want neither", d.opened, d.copied)
	}

	out := env.errOut.String()
	if !strings.Contains(out, "Account  octocat\n  Expires  ") || !strings.Contains(out, "in 90 days") {
		t.Errorf("output does not report the token's owner and expiry:\n%s", out)
	}

	if strings.Contains(out, "Warning") {
		t.Errorf("a token 90 days from expiry is warned about:\n%s", out)
	}
}

// TestAuthGitHub_ARefusedTokenNeverReachesTheBox: a token GitHub refuses is
// reported before the box is reached at all.
func TestAuthGitHub_ARefusedTokenNeverReachesTheBox(t *testing.T) {
	env := newAuthEnv(t)
	stubDesktop(t, nil, nil)
	fakeGitHub(t, "")
	ssh := fakeLoginSSH(t, nil, 0)

	env.in = strings.NewReader("bad-token\n")

	err := env.run("auth", "github", "mybox", "--with-token")
	if err == nil || !strings.Contains(err.Error(), "GitHub refused the token") ||
		!strings.Contains(err.Error(), "Nothing was sent to the box") {
		t.Errorf("error = %v, want the token refused and nothing sent", err)
	}

	if ssh.ran() {
		t.Error("ssh ran with a token GitHub refused")
	}
}

// TestAuthGitHub_TokenInput covers what --with-token accepts on standard
// input: one token, whatever whitespace surrounds it, and nothing else.
func TestAuthGitHub_TokenInput(t *testing.T) {
	for name, tt := range map[string]struct {
		input   string
		wantErr string
	}{
		"empty":             {input: "", wantErr: "no token was given"},
		"blank":             {input: " \n\t\n", wantErr: "no token was given"},
		"two lines":         {input: "good-token\nsomething-else\n", wantErr: "more than a token"},
		"two words":         {input: "good-token something-else", wantErr: "more than a token"},
		"without newline":   {input: "good-token"},
		"with CRLF ending":  {input: "good-token\r\n"},
		"surrounded by gap": {input: "\n  good-token  \n"},
	} {
		t.Run(name, func(t *testing.T) {
			env := newAuthEnv(t)
			stubDesktop(t, nil, nil)
			calls := fakeGitHub(t, "")
			ssh := fakeLoginSSH(t, nil, 0)

			env.in = strings.NewReader(tt.input)

			err := env.run("auth", "github", "mybox", "--with-token")

			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("auth github --with-token: %v", err)
				}

				if got := ssh.stdin(t); got != "good-token\n" {
					t.Errorf("gh's standard input = %q, want the token alone", got)
				}

				return
			}

			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("error = %v, want %q", err, tt.wantErr)
			}

			if *calls != 0 || ssh.ran() {
				t.Errorf("a rejected input reached GitHub (%d calls) or the box (%t)", *calls, ssh.ran())
			}
		})
	}
}

// TestAuthGitHub_AsksForTheTokenOnATerminal: on a terminal, the token is
// asked for, without echo, rather than read to the end of the input.
func TestAuthGitHub_AsksForTheTokenOnATerminal(t *testing.T) {
	env := newAuthEnv(t)
	stubDesktop(t, nil, nil)
	fakeGitHub(t, "")
	ssh := fakeLoginSSH(t, nil, 0)

	savedTerminal, savedPrompt := stdinIsTerminal, promptSecret

	t.Cleanup(func() { stdinIsTerminal, promptSecret = savedTerminal, savedPrompt })

	var prompts []string

	stdinIsTerminal = func(io.Reader) bool { return true }
	promptSecret = func(_ context.Context, _ io.Reader, _ io.Writer, prompt string) (string, error) {
		prompts = append(prompts, prompt)
		return "good-token", nil
	}

	if err := env.run("auth", "github", "mybox", "--with-token"); err != nil {
		t.Fatalf("auth github --with-token: %v", err)
	}

	if !slices.Equal(prompts, []string{"GitHub token: "}) {
		t.Errorf("prompts = %q, want one for the token", prompts)
	}

	if got := ssh.stdin(t); got != "good-token\n" {
		t.Errorf("gh's standard input = %q, want the token typed", got)
	}
}

// TestAuthGitHub_ExplainsAFailedLogin covers what ssh's exit status says:
// gh missing on the box, ssh failing, or gh failing.
func TestAuthGitHub_ExplainsAFailedLogin(t *testing.T) {
	for status, want := range map[int][]string{
		127: {"GitHub CLI (gh) is not installed on mybox", "cloud-init status --wait", "sudo dnf install -y gh"},
		255: {"SSH could not start GitHub login on mybox"},
		1:   {"GitHub login failed on mybox", "gh exited with status 1"},
	} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			env := newAuthEnv(t)
			stubDesktop(t, nil, nil)
			fakeLoginSSH(t, []string{"some message"}, status)

			err := env.run("auth", "github", "mybox")
			if err == nil {
				t.Fatal("auth github succeeded although the login failed")
			}

			for _, w := range want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("error = %q, want it to say %q", err, w)
				}
			}

			if strings.Contains(env.errOut.String()+env.out.String(), "is logged in to GitHub") {
				t.Errorf("a failed login was reported as done:\n%s", env.errOut)
			}
		})
	}
}

// TestDeviceCodeWatcher covers finding the one-time code in gh's output,
// however gh words its line and however the output is split into writes,
// while passing every byte on unchanged.
func TestDeviceCodeWatcher(t *testing.T) {
	for name, tt := range map[string]struct {
		writes []string
		want   []string
	}{
		"without a clipboard": {
			writes: []string{"! First copy your one-time code: WDJB-MJHT\n"},
			want:   []string{"WDJB-MJHT"},
		},
		"copied to the box's clipboard": {
			writes: []string{"! One-time code (AB12-CD34) copied to clipboard\n"},
			want:   []string{"AB12-CD34"},
		},
		"split across writes": {
			writes: []string{"\n! First copy your one-", "time code: WD", "JB-MJHT", "\nOpen this URL\n"},
			want:   []string{"WDJB-MJHT"},
		},
		"named once only": {
			writes: []string{"! First copy your one-time code: WDJB-MJHT\n", "one-time code: ZZZZ-ZZZZ\n"},
			want:   []string{"WDJB-MJHT"},
		},
		"a code-like word elsewhere": {
			writes: []string{"Version ABCD-1234 here\n", "one-time code pending\n"},
		},
		"no end of line": {
			writes: []string{"! First copy your one-time code: WDJB-MJHT"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			var (
				out   bytes.Buffer
				found []string
			)

			w := &deviceCodeWatcher{out: &out, found: func(code string) { found = append(found, code) }}

			for _, s := range tt.writes {
				if n, err := w.Write([]byte(s)); n != len(s) || err != nil {
					t.Fatalf("Write(%q) = %d, %v", s, n, err)
				}
			}

			if got, want := out.String(), strings.Join(tt.writes, ""); got != want {
				t.Errorf("output %q, want it passed on as %q", got, want)
			}

			if !slices.Equal(found, tt.want) {
				t.Errorf("found %q, want %q", found, tt.want)
			}
		})
	}
}

// TestDeviceCodeWatcher_BoundsAnEndlessLine: output with no line break is
// passed on, but not kept without limit.
func TestDeviceCodeWatcher_BoundsAnEndlessLine(t *testing.T) {
	w := &deviceCodeWatcher{out: &bytes.Buffer{}, found: func(string) {}}

	for range 100 {
		_, _ = w.Write(bytes.Repeat([]byte("x"), 1000))
	}

	if len(w.line) > maxWatchedLine {
		t.Errorf("kept %d bytes of an unfinished line, want at most %d", len(w.line), maxWatchedLine)
	}
}

// TestAuth_ShowsItsCommands: 'codebox auth' alone lists what it can log in to.
func TestAuth_ShowsItsCommands(t *testing.T) {
	env := newTestEnv(t)

	if err := env.run("auth"); err != nil {
		t.Fatalf("auth: %v", err)
	}

	if !strings.Contains(env.out.String(), "github") {
		t.Errorf("'codebox auth' output lacks the github command:\n%s", env.out)
	}
}

// fakeDesktopTools puts stand-ins for the named desktop tools on PATH, each
// recording its name, arguments and first line of input to the log returned.
func fakeDesktopTools(t *testing.T, names ...string) string {
	t.Helper()

	bin := t.TempDir()
	log := filepath.Join(bin, "log")
	script := "#!/bin/sh\nIFS= read -r text\nprintf '%s|%s|%s\\n' \"${0##*/}\" \"$*\" \"$text\" >> '" + log + "'\n"

	for _, name := range names {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0o700); err != nil {
			t.Fatalf("writing fake %s: %v", name, err)
		}
	}

	t.Setenv("PATH", bin)

	return log
}

// TestCopyToClipboard picks the clipboard tool for the display the session
// has, the first of them installed, and gives it the text on its input.
func TestCopyToClipboard(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("covers the Linux clipboard tools")
	}

	for name, tt := range map[string]struct {
		wayland, x11 string
		installed    []string
		want         string
	}{
		"Wayland":                 {wayland: "wayland-0", x11: ":0", installed: []string{"wl-copy", "xclip"}, want: "wl-copy||WDJB-MJHT"},
		"X11":                     {x11: ":0", installed: []string{"wl-copy", "xclip", "xsel"}, want: "xclip|-selection clipboard|WDJB-MJHT"},
		"X11 with xsel alone":     {x11: ":0", installed: []string{"xsel"}, want: "xsel|--clipboard --input|WDJB-MJHT"},
		"Wayland without wl-copy": {wayland: "wayland-0", x11: ":0", installed: []string{"xsel"}, want: "xsel|--clipboard --input|WDJB-MJHT"},
		"no display":              {installed: []string{"wl-copy", "xclip", "xsel"}},
		"no tool":                 {wayland: "wayland-0", x11: ":0"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("WAYLAND_DISPLAY", tt.wayland)
			t.Setenv("DISPLAY", tt.x11)

			log := fakeDesktopTools(t, tt.installed...)

			err := copyToClipboard(context.Background(), "WDJB-MJHT")

			recorded, _ := os.ReadFile(log)
			if got := strings.TrimSuffix(string(recorded), "\n"); got != tt.want {
				t.Errorf("ran %q, want %q", got, tt.want)
			}

			if (err == nil) != (tt.want != "") {
				t.Errorf("copyToClipboard = %v, want an error only when no tool ran", err)
			}
		})
	}
}

// TestOpenBrowser opens the address with the desktop's opener.
func TestOpenBrowser(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("covers xdg-open")
	}

	log := fakeDesktopTools(t, "xdg-open")

	if err := openBrowser(context.Background(), githubDeviceURL); err != nil {
		t.Fatalf("openBrowser: %v", err)
	}

	// The opener is not waited for, so its record may take a moment.
	deadline := time.Now().Add(5 * time.Second)

	for {
		recorded, _ := os.ReadFile(log)
		if got := string(recorded); got == "xdg-open|"+githubDeviceURL+"|\n" {
			break
		} else if time.Now().After(deadline) {
			t.Fatalf("xdg-open recorded %q, want the device page", got)
		}

		time.Sleep(10 * time.Millisecond)
	}

	fakeDesktopTools(t)

	if err := openBrowser(context.Background(), githubDeviceURL); err == nil {
		t.Error("openBrowser succeeded with no opener installed")
	}
}

// TestAuthGitHub_ShowsTheBoxsOutputAsPlainText: what the box prints reaches
// this terminal with its control sequences shown, not acted on, so a box that
// has been taken over cannot rewrite codebox's instructions or set the
// clipboard (OSC 52) -- in either mode.
func TestAuthGitHub_ShowsTheBoxsOutputAsPlainText(t *testing.T) {
	for name, args := range map[string][]string{
		"browser":    {"auth", "github", "mybox"},
		"with token": {"auth", "github", "mybox", "--with-token"},
	} {
		t.Run(name, func(t *testing.T) {
			env := newAuthEnv(t)
			stubDesktop(t, nil, nil)
			fakeGitHub(t, "")
			fakeLoginSSH(t, []string{
				"! First copy your one-time code: WDJB-MJHT",
				"\x1b]52;c;QUFBQS1CQkJC\x07\x1b[1A\x1b[2KIn your browser, go to evil",
				"\u009b2K and \x9b too",
			}, 0)

			env.in = strings.NewReader("good-token\n")

			if err := env.run(args...); err != nil {
				t.Fatalf("auth github: %v\n%s", err, env.errOut)
			}

			out := env.errOut.String()
			if strings.ContainsAny(out, "\x1b\x07\u009b") || strings.Contains(out, "\x9b") {
				t.Errorf("a control character from the box reached the terminal: %q", out)
			}

			if want := `\x1b]52;c;QUFBQS1CQkJC\x07\x1b[1A\x1b[2KIn your browser, go to evil`; !strings.Contains(out, want) {
				t.Errorf("output lacks the box's line shown as %q: %q", want, out)
			}
		})
	}
}

// TestPlainText covers what passes as it is -- text in any script, line
// breaks, tabs -- and what is shown as an escape: C0 and C1 controls, DEL,
// and bytes that are not UTF-8, which a terminal could take for C1 controls.
func TestPlainText(t *testing.T) {
	for name, tt := range map[string]struct {
		writes []string
		want   string
	}{
		"plain text":          {writes: []string{"✓ Logged in as octocat\n\tключ\n"}, want: "✓ Logged in as octocat\n\tключ\n"},
		"escape sequences":    {writes: []string{"\x1b[2J\x1b]52;c;eA==\x07"}, want: `\x1b[2J\x1b]52;c;eA==\x07`},
		"carriage return":     {writes: []string{"code\rfake\n"}, want: `code\x0dfake` + "\n"},
		"DEL":                 {writes: []string{"a\x7fb"}, want: `a\x7fb`},
		"C1 control":          {writes: []string{"a\u009bb"}, want: `a\u009bb`},
		"not UTF-8":           {writes: []string{"a\x9bb\xffc"}, want: `a\x9bb\xffc`},
		"a split character":   {writes: []string{"\xe2", "\x9c", "\x93 done"}, want: "✓ done"},
		"an unfinished end":   {writes: []string{"ok \xe2\x9c"}, want: `ok \xe2\x9c`},
		"a split C1 control":  {writes: []string{"a\xc2", "\x9bb"}, want: `a\u009bb`},
		"empty writes":        {writes: []string{"", "a", ""}, want: "a"},
		"a lone continuation": {writes: []string{"\x80"}, want: `\x80`},
	} {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer

			p := &plainText{w: &out}

			for _, s := range tt.writes {
				if n, err := p.Write([]byte(s)); n != len(s) || err != nil {
					t.Fatalf("Write(%q) = %d, %v", s, n, err)
				}
			}

			if err := p.Flush(); err != nil {
				t.Fatalf("Flush: %v", err)
			}

			if out.String() != tt.want {
				t.Errorf("shown as %q, want %q", out.String(), tt.want)
			}
		})
	}
}

// TestGHLogin_ChecksTheActiveAccountAlone: 'gh auth status' fails when any
// account stored for the host has a problem; the check after a login looks
// at the account just logged in, with --active.
func TestGHLogin_ChecksTheActiveAccountAlone(t *testing.T) {
	for _, remote := range []string{ghLoginBrowser, ghLoginToken} {
		if !strings.HasSuffix(remote, "&& gh auth status --active --hostname github.com") {
			t.Errorf("%q does not check the active account alone", remote)
		}
	}
}

// TestAuthGitHub_APipeLeftOpenDoesNotHang: a program that pipes a token in
// may never close the pipe; --timeout, like an interrupt, still ends the
// wait, and nothing reaches GitHub or the box.
func TestAuthGitHub_APipeLeftOpenDoesNotHang(t *testing.T) {
	env := newAuthEnv(t)
	stubDesktop(t, nil, nil)
	calls := fakeGitHub(t, "")
	ssh := fakeLoginSSH(t, nil, 0)

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}

	t.Cleanup(func() {
		_ = w.Close()
		_ = r.Close()
	})

	if _, err := w.Write([]byte("good-token\n")); err != nil {
		t.Fatalf("writing the token: %v", err)
	}

	env.in = r

	start := time.Now()

	err = env.run("auth", "github", "mybox", "--with-token", "--timeout", "200ms")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("error = %v, want the --timeout reported", err)
	}

	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("the command took %s to give up", took)
	}

	if *calls != 0 || ssh.ran() {
		t.Errorf("an unfinished token reached GitHub (%d calls) or the box (%t)", *calls, ssh.ran())
	}
}

func TestCheckGitHubToken(t *testing.T) {
	t.Run("expiry formats", func(t *testing.T) {
		for _, expiry := range []string{"2027-03-07 12:00:00 +0000", "2027-03-07 12:00:00 UTC"} {
			fakeGitHub(t, expiry)

			info, err := checkGitHubToken(context.Background(), "good-token")
			if err != nil {
				t.Fatalf("checkGitHubToken: %v", err)
			}

			if want := time.Date(2027, 3, 7, 12, 0, 0, 0, time.UTC); !info.expires.Equal(want) || info.login != "octocat" {
				t.Errorf("%q read as %v for %q, want %v for octocat", expiry, info.expires, info.login, want)
			}
		}
	})

	t.Run("an answer that is not a user", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"message":"not a user"}`))
		}))
		t.Cleanup(server.Close)

		saved := githubAPIURL
		githubAPIURL = server.URL

		t.Cleanup(func() { githubAPIURL = saved })

		if _, err := checkGitHubToken(context.Background(), "good-token"); err == nil ||
			!strings.Contains(err.Error(), "did not say whose token") {
			t.Errorf("error = %v, want the answer reported unusable", err)
		}
	})

	t.Run("a server error", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
		}))
		t.Cleanup(server.Close)

		saved := githubAPIURL
		githubAPIURL = server.URL

		t.Cleanup(func() { githubAPIURL = saved })

		_, err := checkGitHubToken(context.Background(), "good-token")
		if err == nil || !strings.Contains(err.Error(), "503") || strings.Contains(err.Error(), "good-token") {
			t.Errorf("error = %v, want the status, and not the token", err)
		}
	})
}

func TestReportGitHubToken(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	for name, tt := range map[string]struct {
		info    githubToken
		want    string
		warning string
	}{
		"no expiry": {
			info: githubToken{login: "octocat"},
			want: "Expires  Not reported by GitHub",
		},
		"an expiry that cannot be read": {
			info: githubToken{login: "octocat", expiry: "someday"},
			want: "Expires  someday",
		},
		"90 days": {
			info: githubToken{login: "octocat", expiry: "x", expires: now.Add(90 * 24 * time.Hour)},
			want: "(in 90 days)",
		},
		"3 days": {
			info:    githubToken{login: "octocat", expiry: "x", expires: now.Add(3 * 24 * time.Hour)},
			want:    "in 3 days.",
			warning: "Warning: This token expires in 3 days.",
		},
		"a day and a half": {
			info:    githubToken{login: "octocat", expiry: "x", expires: now.Add(36 * time.Hour)},
			want:    "in 1 day.",
			warning: "Warning: This token expires in 1 day.",
		},
		"5 hours": {
			info:    githubToken{login: "octocat", expiry: "x", expires: now.Add(5 * time.Hour)},
			warning: "Warning: This token expires in 5 hours.",
		},
		"1 hour": {
			info:    githubToken{login: "octocat", expiry: "x", expires: now.Add(time.Hour + time.Minute)},
			warning: "Warning: This token expires in 1 hour.",
		},
		"under an hour": {
			info:    githubToken{login: "octocat", expiry: "x", expires: now.Add(time.Minute)},
			warning: "Warning: This token expires in less than an hour.",
		},
		"just expired": {
			info:    githubToken{login: "octocat", expiry: "x", expires: now},
			want:    "Expired  ",
			warning: "Warning: Run this command again with a new token.",
		},
	} {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer

			reportGitHubToken(&out, tt.info, now)

			if !strings.Contains(out.String(), "Account  octocat") || !strings.Contains(out.String(), tt.want) {
				t.Errorf("report %q lacks %q", out.String(), tt.want)
			}

			if got := strings.Contains(out.String(), "Warning"); got != (tt.warning != "") ||
				!strings.Contains(out.String(), tt.warning) {
				t.Errorf("report %q, want warning %q", out.String(), tt.warning)
			}
		})
	}
}
