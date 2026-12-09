// Package browser opens the server's sign-in link in the default browser, after checking it: https (plain http only
// to a loopback API, the local stack) on the API's own site, so a hostile or tampered answer cannot make the OS open
// a local file, a network share or a program.
package browser

import (
	"fmt"
	"net"
	"net/url"
	"os/exec"
	"runtime"
	"strings"
)

// Check returns the sign-in link if it is safe to open for the API at apiURL: scheme https (http only from a
// loopback API to a loopback link: the local stack), no user info, no control characters, and a host on the API's site (the API
// host, its parent domain, or a subdomain of that parent: api.underseal.io allows underseal.io and *.underseal.io).
func Check(raw, apiURL string) (string, error) {
	bad := func(why string) (string, error) {
		return "", fmt.Errorf("the server sent a sign-in link that is not safe to open (%s)", why)
	}
	if strings.ContainsFunc(raw, func(r rune) bool { return r <= ' ' || r == 0x7f || r == '"' || r == '\\' }) {
		return bad("unexpected characters")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return bad("not a URL")
	}
	api, err := url.Parse(apiURL)
	if err != nil || api.Hostname() == "" {
		return bad("no API URL to compare it with")
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && isLoopback(u.Hostname()) && isLoopback(api.Hostname()): // the local stack
	default:
		return bad("scheme " + u.Scheme)
	}
	if u.User != nil || u.Opaque != "" {
		return bad("user info")
	}
	if !sameSite(strings.ToLower(u.Hostname()), strings.ToLower(api.Hostname())) {
		return bad("host " + u.Hostname() + " is not " + api.Hostname() + "'s site")
	}
	return u.String(), nil
}

func isLoopback(h string) bool {
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// sameSite: h is the API host, or its parent domain or a subdomain of the parent (IP hosts: equal only).
func sameSite(h, api string) bool {
	if h == "" {
		return false
	}
	if h == api || (isLoopback(h) && isLoopback(api)) {
		return true
	}
	if net.ParseIP(api) != nil || !strings.Contains(api, ".") {
		return false
	}
	parent := api
	if i := strings.IndexByte(api, '.'); strings.Count(api, ".") >= 2 {
		parent = api[i+1:]
	}
	return h == parent || strings.HasSuffix(h, "."+parent)
}

// Opener opens checked links; Disabled turns it off (UNDERSEAL_NO_BROWSER, headless machines, tests).
type Opener struct {
	Disabled bool
	// Run starts a command (nil = exec.Command(...).Start); tests record the call.
	Run func(name string, args ...string) error
}

// Open opens raw in the default browser if Check passes (best effort: the caller also shows the link).
func (o Opener) Open(raw, apiURL string) error {
	link, err := Check(raw, apiURL)
	if err != nil || o.Disabled {
		return err
	}
	name, args := "xdg-open", []string{link}
	switch runtime.GOOS {
	case "darwin":
		name = "open"
	case "windows":
		name, args = "rundll32", []string{"url.dll,FileProtocolHandler", link}
	}
	run := o.Run
	if run == nil {
		run = func(name string, args ...string) error {
			cmd := exec.Command(name, args...)
			if err := cmd.Start(); err != nil {
				return err
			}
			go cmd.Wait()
			return nil
		}
	}
	return run(name, args...)
}
