package filter

import "testing"

func TestIPv4SentencePunctuation(t *testing.T) {
	f := newFilter(t)
	for _, tc := range []struct{ input, want string }{
		{"Server 192.0.2.19.", "Server [IP]."},
		{"Server 192.0.2.19. Next sentence.", "Server [IP]. Next sentence."},
		{"Server 192.0.2.19...", "Server [IP]..."},
		{"Server \"192.0.2.19.\"", "Server \"[IP].\""},
		{"服务器 192.0.2.19。", "服务器 [IP]。"},
		{"Server 192.0.2.19; next", "Server [IP]; next"},
		{"Server 192.0.2.19:8080", "Server [IP]:8080"},
		{"http://192.0.2.19/path", "http://[IP]/path"},
	} {
		t.Run(tc.input, func(t *testing.T) {
			if got := f.Redact(tc.input).Redacted; got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestIPv4DoesNotRedactPartialDottedTokens(t *testing.T) {
	f := newFilter(t)
	for _, input := range []string{
		"192.0.2.19.5", "192.0.2.19.example", "192.0.2.19._name",
		"192.0.2.19.-name", "999.192.0.2.19", "192.0.2.999", "192.0.2.1999",
	} {
		t.Run(input, func(t *testing.T) {
			if got := f.Redact(input).Redacted; got != input {
				t.Fatalf("partial dotted token was changed: %q", got)
			}
		})
	}
}
