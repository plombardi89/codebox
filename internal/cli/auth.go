package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/spf13/cobra"

	"github.com/plombardi89/codebox/internal/provider"
)

func newAuthCmd(reg *provider.Registry, dataDir *string, log *slog.Logger) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "auth",
		Short: "Log a codebox in to the services its agents use",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return cmd.Help()
		},
	}

	cmd.AddCommand(newAuthGitHubCmd(reg, dataDir, log))

	return cmd
}

func newAuthGitHubCmd(reg *provider.Registry, dataDir *string, log *slog.Logger) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "github <name>",
		Short: "Log the GitHub CLI on a codebox in to GitHub",
		Long: "Log the GitHub CLI, gh, on a codebox in to GitHub, and set git on the box up\n" +
			"to use that login when it pushes over HTTPS.\n\n" +
			"By default gh logs in with GitHub's device flow. codebox runs it on the box,\n" +
			"shows its output as plain text, tries to open " + githubDeviceURL + "\n" +
			"in your browser here, and copies the one-time code gh shows to your clipboard\n" +
			"if it can. Enter the code there and approve: gh on the box then receives a\n" +
			"token of its own from GitHub, which never passes through this machine. It has\n" +
			"gh's standard scopes -- repo, read:org and gist -- so it reaches every\n" +
			"repository you can. It does not expire, unless gh on the box is set to use\n" +
			"expiring credentials, which it then refreshes itself. 'gh auth logout' on\n" +
			"the box signs it out; from gh 2.106 on, that also revokes its token.\n\n" +
			"--with-token logs in with a token of your own instead, such as a fine-grained\n" +
			"personal access token limited to the repositories the box works on. It is\n" +
			"read from standard input, or asked for without echo when that is a terminal,\n" +
			"and checked with GitHub first: a token GitHub refuses is not sent to the box.\n" +
			"codebox says when GitHub says the token expires, and warns when that is in\n" +
			"less than 7 days. It reaches the box only on ssh's standard input, never on a\n" +
			"command line.\n\n" +
			"Run it again to log in anew, for example with a new token.",
		Args:              withBoxName(cobra.ExactArgs(1)),
		ValidArgsFunction: completeBoxNames(dataDir, log),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runAuthGitHub(cmd, args, reg, *dataDir, log)
		},
	}

	cmd.Flags().Bool("with-token", false,
		"log in with a token read from standard input, checked with GitHub first, instead of in the browser")
	addPublicFlag(cmd)

	addWaitFlag(cmd, "")

	return cmd
}

// githubDeviceURL is where GitHub's device flow asks for the one-time code.
// codebox opens this address, and no other: what the box prints is not
// trusted to name the page the browser opens.
const githubDeviceURL = "https://github.com/login/device"

// ghLoginRest sets git on the box up to push over HTTPS with gh's login, and
// reports the account gh logged in as. --active checks that account alone:
// without it, gh fails the check when any other account it has stored for
// the host has a problem, and a login that worked would be reported failed.
const ghLoginRest = "gh auth setup-git --hostname github.com && gh auth status --active --hostname github.com"

// ghLoginBrowser logs gh in with GitHub's device flow. Without a terminal, gh
// prints its one-time code and the address to enter it at, and waits for the
// approval; it asks nothing.
const ghLoginBrowser = "gh auth login --hostname github.com --git-protocol https --skip-ssh-key --web && " +
	ghLoginRest

// ghLoginToken logs gh in with the token on its standard input.
const ghLoginToken = "gh auth login --hostname github.com --git-protocol https --with-token && " + ghLoginRest

// tokenExpiryWarning is how close to its expiry a token passed with
// --with-token is warned about.
const tokenExpiryWarning = 7 * 24 * time.Hour

func runAuthGitHub(
	cmd *cobra.Command, args []string, reg *provider.Registry, dataDir string, log *slog.Logger,
) error {
	name := args[0]

	st, err := loadRunningBox(dataDir, name)
	if err != nil {
		return err
	}

	public := boolFlag(cmd, "public")
	if public {
		if err := checkPublicAddress(reg, st); err != nil {
			return err
		}
	}

	withToken := boolFlag(cmd, "with-token")

	// The token is read and checked before the box is reached, so that a
	// wrong one fails at once rather than after a wait for SSH.
	var token string

	if withToken {
		if token, err = readGitHubToken(cmd); err != nil {
			return err
		}

		info, err := checkGitHubToken(cmd.Context(), token)
		if err != nil {
			return err
		}

		reportGitHubToken(cmd.ErrOrStderr(), info, time.Now())
	}

	timeout, err := waitTimeout(cmd)
	if err != nil {
		return err
	}

	// First, so a data directory ssh cannot be pointed into fails before
	// any wait.
	if _, err := sshConfigFile(dataDir); err != nil {
		return err
	}

	host, err := connectAddress(cmd, dataDir, st, timeout, public, setUpByCloudInit(reg, st), log)
	if err != nil {
		return err
	}

	target, err := boxSSHTarget(cmd.Context(), dataDir, st, host, sshRoute{public: public}, log)
	if err != nil {
		return err
	}

	sshPath, err := exec.LookPath("ssh")
	if err != nil {
		return fmt.Errorf("finding ssh binary: %w", err)
	}

	// -T: gh runs without a terminal, so that it asks nothing and prints
	// what the device flow needs plainly.
	remote := ghLoginBrowser
	if withToken {
		remote = ghLoginToken
	}

	sshArgs := slices.Concat(target.args("-T"), []string{remote})

	log.Debug("SSH arguments", "args", strings.Join(append([]string{"ssh"}, sshArgs...), " "))

	ctx := cmd.Context()
	errOut := cmd.ErrOrStderr()

	// G204: sshPath comes from exec.LookPath, and sshArgs are built from a
	// validated box name and constants; the token goes on standard input.
	login := exec.CommandContext(ctx, sshPath, sshArgs...) //nolint:gosec // See note above.

	writeProgress(errOut, "Logging %s in to GitHub...\n", name)

	// The box's output is shown as plain text: a box that has been taken
	// over must not be able to drive this terminal, to rewrite what codebox
	// says or to set the clipboard. One writer takes both streams, so exec
	// writes to it from a single goroutine.
	boxOut := &plainText{w: errOut}

	var output io.Writer = boxOut

	if withToken {
		login.Stdin = strings.NewReader(token + "\n")
	} else {
		output = &deviceCodeWatcher{out: boxOut, found: func(code string) {
			announceDeviceCode(ctx, errOut, code)
		}}
	}

	login.Stdout = output
	login.Stderr = output

	err = login.Run()

	ignoreErr(boxOut.Flush())

	if err != nil {
		return ghLoginError(ctx, name, err)
	}

	_, err = fmt.Fprintf(errOut, "%s is logged in to GitHub; git on the box pushes over HTTPS with this login.\n", name)

	return err
}

// ghLoginError explains why logging a box in to GitHub failed. gh's and
// ssh's own messages have been shown already.
func ghLoginError(ctx context.Context, name string, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}

	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		return fmt.Errorf("running ssh: %w", err)
	}

	switch code := exitErr.ExitCode(); code {
	case 127:
		return fmt.Errorf("the GitHub CLI, gh, is not installed on %s. If the box was created moments ago, its "+
			"setup may still be running: 'cloud-init status --wait' on the box waits for it. A box created "+
			"before gh was added needs 'sudo dnf install -y gh'", name)
	case 255:
		return fmt.Errorf("ssh could not run the login on %s; see ssh's message above", name)
	default:
		return fmt.Errorf("logging %s in to GitHub failed: gh exited with status %d; see its message above", name, code)
	}
}

// deviceCodeWatcher passes gh's output on to out, and calls found with the
// one-time code of GitHub's device flow when gh first prints it.
type deviceCodeWatcher struct {
	out   io.Writer
	found func(code string)

	line []byte
	done bool
}

// deviceCode matches a one-time code of GitHub's device flow, such as
// "WDJB-MJHT".
var deviceCode = regexp.MustCompile(`\b[A-Z0-9]{4}-[A-Z0-9]{4}\b`)

// maxWatchedLine bounds what deviceCodeWatcher keeps of a line it has not seen
// the end of.
const maxWatchedLine = 4096

func (w *deviceCodeWatcher) Write(p []byte) (int, error) {
	n, err := w.out.Write(p)

	if w.done {
		return n, err
	}

	w.line = append(w.line, p[:n]...)

	for !w.done {
		end := bytes.IndexByte(w.line, '\n')
		if end < 0 {
			break
		}

		line := string(w.line[:end])
		w.line = w.line[end+1:]

		// gh words the line differently depending on whether it copied
		// the code to the box's own clipboard, but it always names it.
		if !strings.Contains(strings.ToLower(line), "one-time code") {
			continue
		}

		if code := deviceCode.FindString(line); code != "" {
			w.done = true
			w.line = nil
			w.found(code)
		}
	}

	if over := len(w.line) - maxWatchedLine; over > 0 {
		w.line = w.line[over:]
	}

	return n, err
}

// announceDeviceCode tries to open GitHub's device flow page here, copies the
// code to the clipboard, and says what to do with them. An opener that starts
// may still fail to show a browser, so the page is named either way.
func announceDeviceCode(ctx context.Context, out io.Writer, code string) {
	tried := ""
	if err := openBrowser(ctx, githubDeviceURL); err == nil {
		tried = " (codebox has tried to open it)"
	}

	copied := ""
	if err := copyToClipboard(ctx, code); err == nil {
		copied = " (copied to your clipboard)"
	}

	writeProgress(out, "In your browser, go to %s%s, enter the code %s%s, and approve.\n",
		githubDeviceURL, tried, code, copied)
}

// plainText passes text on to w with its terminal control characters shown
// rather than acted on, as escapes such as \x1b; line breaks and tabs pass as
// they are. Characters are judged whole: a UTF-8 sequence split across writes
// is kept until its end comes, and Flush passes on what is left at the end.
type plainText struct {
	w       io.Writer
	pending []byte
}

func (p *plainText) Write(b []byte) (int, error) {
	data := append(p.pending, b...)
	p.pending = nil

	for i := max(len(data)-utf8.UTFMax+1, 0); i < len(data); i++ {
		if utf8.RuneStart(data[i]) && !utf8.FullRune(data[i:]) {
			p.pending = slices.Clone(data[i:])
			data = data[:i]

			break
		}
	}

	if _, err := p.w.Write(neutralize(data)); err != nil {
		return 0, err
	}

	return len(b), nil
}

// Flush passes on an unfinished UTF-8 sequence left at the end of the text.
func (p *plainText) Flush() error {
	if len(p.pending) == 0 {
		return nil
	}

	_, err := p.w.Write(neutralize(p.pending))
	p.pending = nil

	return err
}

// neutralize renders the C0 and C1 control characters in text, and bytes that
// are not UTF-8, which a terminal could take for C1 controls, as escapes.
func neutralize(text []byte) []byte {
	out := make([]byte, 0, len(text))

	for len(text) > 0 {
		r, size := utf8.DecodeRune(text)

		switch {
		case r == utf8.RuneError && size == 1:
			out = fmt.Appendf(out, `\x%02x`, text[0])
		case r == '\n' || r == '\t':
			out = append(out, text[:size]...)
		case r < 0x20 || r == 0x7f:
			out = fmt.Appendf(out, `\x%02x`, r)
		case r >= 0x80 && r < 0xa0:
			out = fmt.Appendf(out, `\u%04x`, r)
		default:
			out = append(out, text[:size]...)
		}

		text = text[size:]
	}

	return out
}

// openBrowser opens url in the browser on this machine. A variable for tests.
var openBrowser = func(ctx context.Context, url string) error {
	opener := "xdg-open"
	if runtime.GOOS == "darwin" {
		opener = "open"
	}

	path, err := exec.LookPath(opener)
	if err != nil {
		return err
	}

	// G204: path comes from exec.LookPath, and url is githubDeviceURL.
	browser := exec.CommandContext(ctx, path, url) //nolint:gosec // See note above.

	if err := browser.Start(); err != nil {
		return err
	}

	// Some openers wait for the browser they start; nothing waits for them.
	go func() { ignoreErr(browser.Wait()) }()

	return nil
}

// copyToClipboard puts text on the clipboard of this machine. A variable for
// tests.
var copyToClipboard = func(ctx context.Context, text string) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	for _, tool := range clipboardTools() {
		path, err := exec.LookPath(tool[0])
		if err != nil {
			continue
		}

		// G204: path comes from exec.LookPath, and its arguments are constants.
		cmd := exec.CommandContext(ctx, path, tool[1:]...) //nolint:gosec // See note above.
		cmd.Stdin = strings.NewReader(text)

		return cmd.Run()
	}

	return errors.New("no clipboard tool found")
}

// clipboardTools returns the commands that can set the clipboard here, each
// with its arguments, in order of preference.
func clipboardTools() [][]string {
	if runtime.GOOS == "darwin" {
		return [][]string{{"pbcopy"}}
	}

	var tools [][]string

	if os.Getenv("WAYLAND_DISPLAY") != "" {
		tools = append(tools, []string{"wl-copy"})
	}

	if os.Getenv("DISPLAY") != "" {
		tools = append(tools, []string{"xclip", "-selection", "clipboard"}, []string{"xsel", "--clipboard", "--input"})
	}

	return tools
}

// readGitHubToken reads the token for --with-token from standard input,
// asking for it without echo when that is a terminal.
func readGitHubToken(cmd *cobra.Command) (string, error) {
	in := cmd.InOrStdin()

	var (
		raw string
		err error
	)

	if stdinIsTerminal(in) {
		raw, err = promptSecret(cmd.Context(), in, cmd.ErrOrStderr(), "GitHub token: ")
	} else {
		raw, err = readAll(cmd.Context(), io.LimitReader(in, 64*1024))
	}

	if err != nil {
		return "", fmt.Errorf("reading the token: %w", err)
	}

	token := strings.TrimSpace(raw)

	switch {
	case token == "":
		return "", errors.New("no token was given: pipe one in on standard input, for example " +
			"'codebox auth github <name> --with-token < token.txt'")
	case strings.ContainsAny(token, " \t\r\n"):
		return "", errors.New("standard input holds more than a token: give the token alone")
	}

	return token, nil
}

// readAll reads in to its end, or until ctx is done: a program piping a token
// in may write it and never close the pipe, and an interrupt or --timeout must
// still end the wait. The read itself is abandoned then.
func readAll(ctx context.Context, in io.Reader) (string, error) {
	type result struct {
		data []byte
		err  error
	}

	read := make(chan result, 1)

	go func() {
		data, err := io.ReadAll(in)
		read <- result{data, err}
	}()

	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case r := <-read:
		return string(r.data), r.err
	}
}

// stdinIsTerminal reports whether standard input is a terminal. A variable
// for tests.
var stdinIsTerminal = isTerminal

// promptSecret asks for a secret on a terminal without echoing it. A variable
// for tests.
//
// Echo is off before the prompt is shown, so nothing typed in answer is
// echoed. The read runs in its own goroutine so that an interrupt ends the
// prompt, as askYesNo's does; either way the terminal is then restored, and
// the abandoned read, which leaves the terminal alone, cannot undo that.
var promptSecret = func(ctx context.Context, in io.Reader, errOut io.Writer, prompt string) (string, error) {
	f, ok := in.(*os.File)
	if !ok {
		return "", errors.New("standard input is not a terminal")
	}

	restore, err := echoOff(int(f.Fd())) //nolint:gosec // G115: a file descriptor is always within int range.
	if err != nil {
		return "", err
	}

	writeProgress(errOut, "%s", prompt)

	type result struct {
		line string
		err  error
	}

	read := make(chan result, 1)

	go func() {
		line, err := bufio.NewReader(f).ReadString('\n')
		if errors.Is(err, io.EOF) {
			err = nil
		}

		read <- result{line, err}
	}()

	select {
	case <-ctx.Done():
		writeProgress(errOut, "\n")

		return "", errors.Join(ctx.Err(), restore())
	case r := <-read:
		writeProgress(errOut, "\n")

		return r.line, errors.Join(r.err, restore())
	}
}

// githubAPIURL is GitHub's REST API. A variable for tests.
var githubAPIURL = "https://api.github.com"

// githubToken is what GitHub says about a token.
type githubToken struct {
	login string
	// expires is when the token expires: zero if it does not, or if
	// GitHub's answer could not be read, which expiry then holds.
	expires time.Time
	expiry  string
}

// checkGitHubToken asks GitHub whose token token is, and when it expires. A
// token GitHub refuses is an error, as is any answer but a user's.
func checkGitHubToken(ctx context.Context, token string) (githubToken, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, githubAPIURL+"/user", http.NoBody)
	if err != nil {
		return githubToken{}, err
	}

	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return githubToken{}, fmt.Errorf("checking the token with GitHub: %w", err)
	}

	defer func() { ignoreErr(resp.Body.Close()) }()

	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized:
		return githubToken{}, errors.New("GitHub refused the token: it is not a valid token, or it has expired " +
			"or been revoked. Nothing was sent to the box")
	default:
		return githubToken{}, fmt.Errorf("checking the token with GitHub: %s. Nothing was sent to the box", resp.Status)
	}

	var user struct {
		Login string `json:"login"`
	}

	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&user); err != nil || user.Login == "" {
		return githubToken{}, errors.New("checking the token with GitHub: GitHub did not say whose token it is. " +
			"Nothing was sent to the box")
	}

	info := githubToken{login: user.Login, expiry: resp.Header.Get("GitHub-Authentication-Token-Expiration")}

	for _, layout := range []string{"2006-01-02 15:04:05 -0700", "2006-01-02 15:04:05 MST"} {
		if t, err := time.Parse(layout, info.expiry); err == nil {
			info.expires = t
			break
		}
	}

	return info, nil
}

// reportGitHubToken says whose token info describes and when it expires,
// with a warning when that is soon.
func reportGitHubToken(out io.Writer, info githubToken, now time.Time) {
	switch {
	case info.expiry == "":
		writeProgress(out, "The token is %s's; GitHub gives no expiry date for it.\n", info.login)
	case info.expires.IsZero():
		writeProgress(out, "The token is %s's, and expires %s.\n", info.login, info.expiry)
	default:
		left := info.expires.Sub(now)

		writeProgress(out, "The token is %s's, and expires on %s, in %s.\n",
			info.login, info.expires.Local().Format("2006-01-02 15:04"), daysLeft(left))

		if left < tokenExpiryWarning {
			writeProgress(out, "Warning: the token expires in %s. Make a new one, and run this again with it.\n",
				daysLeft(left))
		}
	}
}

// daysLeft renders a time left in whole days, or in hours under a day.
func daysLeft(d time.Duration) string {
	hours := max(int(d.Hours()), 0)

	switch {
	case hours == 1:
		return "1 hour"
	case hours < 24:
		return fmt.Sprintf("%d hours", hours)
	case hours < 48:
		return "1 day"
	default:
		return fmt.Sprintf("%d days", hours/24)
	}
}
