package client

import "testing"

// TestAPIErrText: a server error reads as the server's own sentence, the HTTP status after it, no jargon prefix.
func TestAPIErrText(t *testing.T) {
	for _, tc := range []struct {
		e    apiErr
		want string
	}{
		{apiErr{Code: 402, Msg: "Out of credits. An owner can add credits on the Billing page."}, "Out of credits. An owner can add credits on the Billing page. (HTTP 402)"},
		{apiErr{Code: 503}, "the server is restarting or busy (HTTP 503)"},
		{apiErr{Code: 418}, "the server answered HTTP 418"},
		{apiErr{Code: 400, Msg: "bad type", Check: "req_qtype", Question: "q"}, `bad type (HTTP 400) (check req_qtype, question "q")`},
	} {
		if got := tc.e.Error(); got != tc.want {
			t.Errorf("%+v: %q, want %q", tc.e, got, tc.want)
		}
	}
}
