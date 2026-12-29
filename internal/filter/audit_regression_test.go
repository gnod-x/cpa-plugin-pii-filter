package filter

import (
	"strings"
	"testing"
)

func TestAuditCodeAndCredentialBoundaries(t *testing.T) {
	f, err := New("../../rules/gitleaks.toml", Config{})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct{ name, input, want string }{
		{"git config", "GIT_CONFIG_KEY_0=safe.directory", ""},
		{"CSV identifier", "KEY,old_transfer_id", ""},
		{"SQL identifier", "('record_access','write_history')", ""},
		{"module tuple", "'quark_vod.api.dependencies', 'app.api.internal'", ""},
		{"shell variable", `docker run -v "$PWD:/work:ro" -v "$pWd:/src"`, ""},
		{"shell braced variable", `docker run -v "${PWD}:/work:ro"`, ""},
		{"URL template", `f"https://api.example.test/?key={key}&api_key={api_key}&language=zh-CN"`, ""},
		{"URL template subscript", `f"https://api.example.test/?api_key={row['id']}&language=zh-CN"`, ""},
		{"type annotation", "def f(token: str):", ""},
		{"type annotation closing delimiters", "callback = [f(token: bytes)];", ""},
		{"generic key with digits", "KEY,X7wL5pQ9rT4sM2", "KEY,[SECRET]"},
		{"generic key containing stopword", "KEY,aDMin3X9pV4bQz", "KEY,[SECRET]"},
		{"literal pwd", "pwd=fixture7!", "pwd=[SECRET]!"},
		{"quoted pwd", `pwd: "fixture!7"`, `pwd: "[SECRET]"`},
		{"URL credential", "https://example.test/?api_key=fixture7&language=zh-CN", "https://example.test/?api_key=[SECRET]&language=zh-CN"},
		{"URL adjacent credentials", "https://example.test/?token=demo7&pwd=demo8&lang=zh", "https://example.test/?token=[SECRET]&pwd=[SECRET]&lang=zh"},
		{"quoted ampersand", `password: "one&two"`, `password: "[SECRET]"`},
		{"literal braces with spaces", `password: "{not a variable}"`, `password: "[SECRET]"`},
		{"literal braces with hyphen", "password: {not-a-variable}", "password: [SECRET]"},
		{"literal braces with bang", "password: {literal!}", "password: [SECRET]"},
		{"balanced value delimiters", "f(token: a7(b[c]{d}))", "f(token: [SECRET])"},
		{"quoted value delimiters", `f(token: "fixture)]}")`, `f(token: "[SECRET]")`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wantHit := tc.want != ""
			want := tc.want
			if !wantHit {
				want = tc.input
			}
			got := f.Redact(tc.input)
			if got.Hit != wantHit || got.Redacted != want {
				t.Fatalf("hit=%v output=%q, want hit=%v output=%q", got.Hit, got.Redacted, wantHit, want)
			}
			if next := f.Redact(got.Redacted); next.Hit || next.Redacted != want {
				t.Fatal("second pass changed output")
			}
		})
	}
}

func TestAuditCredentialBoundaries(t *testing.T) {
	for _, rules := range []string{"", "../../rules/gitleaks.toml"} {
		f, err := New(rules, Config{})
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct{ input, want string }{
			{`Authorization: Bearer 8d29ae71-462a-4fd8-8f31-ec43e9ed1b52`, `Authorization: Bearer [SECRET]`},
			{`Authorization: Bearer 47a53d128a1c9ef29b57024f86bc7312`, `Authorization: Bearer [SECRET]`},
			{`Bearer 47a53d128a1c9ef29b57024f86bc7312`, `Bearer [SECRET]`},
			{`PIN: 123`, `PIN: [SECRET]`},
			{`token=8d29ae71-462a-4fd8-8f31-ec43e9ed1b52`, `token=[SECRET]`},
			{`https://example.invalid/call?api_key=canary-sensitive-value-769`, `https://example.invalid/call?api_key=[SECRET]`},
			{`password: "canary,part-two!"`, `password: "[SECRET]"`},
			{`password: "canary with spaces!"`, `password: "[SECRET]"`},
			{`password: "escaped\"quote,value"`, `password: "[SECRET]"`},
			{`password: niceTODOpassword7`, `password: [SECRET]`},
			{`password: TODO_real_password7`, `password: [SECRET]`},
			{`password: "literal$HOME"`, `password: "[SECRET]"`},
			{`Authorization: Bearer literal${HOME}tail`, `Authorization: Bearer [SECRET]`},
			{`token=os.environ["SYNTHETIC_TOKEN"]`, `token=os.environ["SYNTHETIC_TOKEN"]`},
			{`api_key = os.getenv("SYNTHETIC_KEY")`, `api_key = os.getenv("SYNTHETIC_KEY")`},
			{`password=Path("/tmp/fixture").read_text()`, `password=Path("/tmp/fixture").read_text()`},
			{`api_key="$SYNTHETIC_API_KEY"`, `api_key="$SYNTHETIC_API_KEY"`},
			{`api_key="${SYNTHETIC_API_KEY}"`, `api_key="${SYNTHETIC_API_KEY}"`},
			{`password: [SECRET]`, `password: [SECRET]`},
		} {
			t.Run(tc.input, func(t *testing.T) {
				got := f.Redact(tc.input)
				if got.Redacted != tc.want {
					t.Fatalf("got %q, want %q", got.Redacted, tc.want)
				}
				if next := f.Redact(got.Redacted); next.Hit || next.Redacted != got.Redacted {
					t.Fatal("second pass changed output")
				}
			})
		}
	}
}

func TestAuditOverlappingSecretsCoverUnion(t *testing.T) {
	f, err := New("../../rules/gitleaks.toml", Config{})
	if err != nil {
		t.Fatal(err)
	}
	input := "Authorization: Bearer sk-" + strings.Repeat("Ab3dEf7hJk2Lm9pQ", 2) + "192.0.2.19"
	if got := f.Redact(input).Redacted; got != "Authorization: Bearer [SECRET]" {
		t.Fatalf("partial credential left: %q", got)
	}
}

func TestAuditGeneratedIdempotence(t *testing.T) {
	f, err := New("../../rules/gitleaks.toml", Config{})
	if err != nil {
		t.Fatal(err)
	}
	values := []string{"fixture-password7", "Ab3dEf7hJk2Lm9pQRs4Tu6Vw8XyZ", "niceTODOpassword7", "[SECRET]", "192.0.2.19"}
	for _, separator := range []string{" ", "\n", ", ", "; ", `" `} {
		for _, first := range values {
			for _, second := range values {
				input := "token=" + first + separator + "api-key-test=" + second
				one := f.Redact(input).Redacted
				if two := f.Redact(one).Redacted; two != one {
					t.Fatalf("not idempotent: %q => %q => %q", input, one, two)
				}
			}
		}
	}
}

func TestAllowedIPsAreExactAndNeverOverrideCredentials(t *testing.T) {
	f, err := New("../../rules/gitleaks.toml", Config{AllowedIPs: []string{"192.0.2.19", "::1"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ input, want string }{
		{"connect http://192.0.2.19:8086", "connect http://192.0.2.19:8086"},
		{"connect 192.0.2.20", "connect [IP]"},
		{"Authorization: Bearer 192.0.2.19", "Authorization: Bearer [SECRET]"},
		{"password: 192.0.2.19", "password: [SECRET]"},
	} {
		if got := f.Redact(tc.input).Redacted; got != tc.want {
			t.Fatalf("got %q want %q", got, tc.want)
		}
	}
	for _, bad := range []string{"192.0.2.0/24", "localhost", "192.0.2.999", ""} {
		if _, err := New("", Config{AllowedIPs: []string{bad}}); err == nil {
			t.Fatal("invalid exact IP accepted")
		}
	}
}
