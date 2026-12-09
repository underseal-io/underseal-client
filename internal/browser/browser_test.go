package browser

import (
	"strings"
	"testing"
)

func TestCheck(t *testing.T) {
	const api = "https://api.underseal.io"
	for _, tc := range []struct {
		link, api string
		ok        bool
	}{
		{"https://underseal.io/device?code=ABCD-EFGH", api, true},
		{"https://console.underseal.io/device?code=ABCD-EFGH", api, true},
		{"https://api.underseal.io/device", api, true},
		{"file:///Applications/Calculator.app", api, false},
		{"smb://evil.example/share", api, false},
		{"\\\\evil.example\\share\\x.exe", api, false},
		{"-a Calculator", api, false},
		{"--args https://underseal.io", api, false},
		{"https://evil.example/device", api, false},
		{"https://underseal.io.evil.example/device", api, false},
		{"https://evilunderseal.io/device", api, false},
		{"https://user:pw@underseal.io/device", api, false},
		{"http://underseal.io/device", api, false},
		{"javascript:alert(1)", api, false},
		{"https://underseal.io/device\"&calc", api, false},
		{"http://127.0.0.1:8080/device?code=X", "http://127.0.0.1:8443", true},
		{"http://localhost:8080/device?code=X", "https://127.0.0.1:8443", true},
		{"http://127.0.0.1:8080/device?code=X", "https://api.underseal.io", false},
		{"https://10.0.0.5/device", "https://127.0.0.1:8443", false},
		{"https://127.0.0.1:9/device", "https://127.0.0.1:8443", true},
	} {
		_, err := Check(tc.link, tc.api)
		if (err == nil) != tc.ok {
			t.Errorf("Check(%q, %q) = %v, want ok=%v", tc.link, tc.api, err, tc.ok)
		}
	}
}

func TestOpen(t *testing.T) {
	var got []string
	o := Opener{Run: func(name string, args ...string) error { got = append([]string{name}, args...); return nil }}
	if err := o.Open("https://underseal.io/device?code=A", "https://api.underseal.io"); err != nil {
		t.Fatal(err)
	}
	if got[len(got)-1] != "https://underseal.io/device?code=A" || strings.HasPrefix(got[len(got)-1], "-") {
		t.Fatalf("ran %v", got)
	}
	got = nil
	if err := o.Open("file:///etc/passwd", "https://api.underseal.io"); err == nil || got != nil {
		t.Fatalf("opened a file link: %v %v", err, got)
	}
	if err := (Opener{Disabled: true, Run: o.Run}).Open("https://underseal.io/x", "https://api.underseal.io"); err != nil || got != nil {
		t.Fatal("disabled opener ran")
	}
}
