// Package alignment holds the release consistency tests (version, hook commands, supported plans).
package alignment

import (
	"encoding/json"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"underseal.dev/client/client"
)

// TestVersionOneSource: the release version is one value. plugin.json, the .mcpb manifest and the binary's default
// (client.Version, what `go build` without tools/build.sh reports) agree, and the newest CHANGELOG entry names it.
func TestVersionOneSource(t *testing.T) {
	var plugin, mcpb struct {
		Version string `json:"version"`
	}
	readJSON(t, "plugin/.claude-plugin/plugin.json", &plugin)
	readJSON(t, "mcpb/manifest.json", &mcpb)
	if !regexp.MustCompile(`^\d+\.\d+\.\d+$`).MatchString(plugin.Version) {
		t.Fatalf("plugin.json version %q is not MAJOR.MINOR.PATCH", plugin.Version)
	}
	if mcpb.Version != plugin.Version || client.Version != plugin.Version {
		t.Fatalf("versions differ: plugin.json %q, mcpb/manifest.json %q, client.Version %q", plugin.Version, mcpb.Version, client.Version)
	}
	b, err := os.ReadFile("CHANGELOG.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, "## ") {
			if !strings.HasPrefix(l, "## "+plugin.Version+" ") {
				t.Fatalf("the newest CHANGELOG entry is %q, not %s", l, plugin.Version)
			}
			return
		}
	}
	t.Fatal("CHANGELOG.md has no entry")
}

// TestHookCommandsQuoted: Claude Code runs hook commands through a shell, so the plugin root (a path that can hold
// spaces) is quoted in every hook command.
func TestHookCommandsQuoted(t *testing.T) {
	var h struct {
		Hooks map[string][]struct {
			Hooks []struct {
				Type    string `json:"type"`
				Command string `json:"command"`
			} `json:"hooks"`
		} `json:"hooks"`
	}
	readJSON(t, "plugin/hooks/hooks.json", &h)
	n := 0
	for ev, groups := range h.Hooks {
		for _, g := range groups {
			for _, c := range g.Hooks {
				n++
				if !strings.HasPrefix(c.Command, `"${CLAUDE_PLUGIN_ROOT}/server/underseal" `) {
					t.Errorf("%s hook command %q: the plugin root is not quoted", ev, c.Command)
				}
			}
		}
	}
	if n != 3 {
		t.Fatalf("%d hook commands, want 3 (SessionStart, UserPromptSubmit, PreToolUse Read)", n)
	}
}

func readJSON(t *testing.T, path string, v any) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
}

// TestVersionLine: `underseal version` names the commit tools/build.sh stamps ("underseal 1.0.0 (4ce0b1b)"), and the
// build stamps it from the commit it builds.
func TestVersionLine(t *testing.T) {
	if got := client.VersionLine(); got != "underseal "+client.Version {
		t.Fatalf("unstamped: %q", got)
	}
	client.Commit = "4ce0b1b"
	defer func() { client.Commit = "" }()
	if got := client.VersionLine(); got != "underseal "+client.Version+" (4ce0b1b)" {
		t.Fatalf("stamped: %q", got)
	}
	b, err := os.ReadFile("tools/build.sh")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "-X underseal.dev/client/client.Commit=${COMMIT:0:7}") ||
		!strings.Contains(string(b), "COMMIT=$(git rev-parse HEAD)") {
		t.Fatal("tools/build.sh does not stamp client.Commit from the commit it builds")
	}
}

// TestSupportedManifest: supported.json (the presets and layouts this client supports) is exactly what the client
// speaks (client.Supported), AcceptPlan takes a plan for each entry (its preset, layout and input), and refuses a plan
// whose preset or layout is not listed, so supported.json and AcceptPlan cannot drift apart.
func TestSupportedManifest(t *testing.T) {
	var m struct {
		Plans []client.SupportedPlan `json:"plans"`
	}
	readJSON(t, "supported.json", &m)
	if !slices.Equal(m.Plans, client.Supported) {
		t.Fatalf("supported.json lists %+v, the client speaks %+v", m.Plans, client.Supported)
	}
	accept := func(preset, layout string, in map[string]any) error {
		b, _ := json.Marshal(map[string]any{"preset": preset, "layout": layout, "input": in})
		_, err := client.AcceptPlan(b)
		return err
	}
	listed := map[client.SupportedPlan]bool{}
	for _, s := range m.Plans {
		listed[s] = true
		in, err := client.InputFor(s.Preset, s.Layout)
		if err != nil {
			t.Fatal(err)
		}
		if err := accept(s.Preset, s.Layout, in); err != nil {
			t.Fatalf("AcceptPlan refuses supported.json's %+v: %v", s, err)
		}
	}
	// every preset and layout the client knows, paired: AcceptPlan takes exactly the listed pairs
	in, _ := client.InputFor(m.Plans[0].Preset, m.Plans[0].Layout)
	for _, p := range []string{client.DevicePreset, "other-preset", "test-n12"} {
		for _, l := range append(slices.Clone(client.PayloadLayouts), "other-layout", "") {
			pin := in
			if x, err := client.InputFor(p, l); err == nil {
				pin = x
			}
			if err := accept(p, l, pin); (err == nil) != listed[client.SupportedPlan{Preset: p, Layout: l}] {
				t.Errorf("AcceptPlan(%s, %s): %v, supported.json lists it: %v", p, l, err, listed[client.SupportedPlan{Preset: p, Layout: l}])
			}
		}
	}
}
