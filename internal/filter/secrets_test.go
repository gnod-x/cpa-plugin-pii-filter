package filter

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRuleAllowlistScopes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gitleaks.toml")
	rules := `
[allowlist]
regexes = ['^GlobalOnly9$']
stopwords = ['canary']

[[rules]]
id = "synthetic"
regex = 'fixture:(?:allowed|plain):([A-Za-z0-9]+)'
secretGroup = 1
[[rules.allowlists]]
regexes = ['^SafeWord$']
[[rules.allowlists]]
regexTarget = "match"
regexes = ['^fixture:allowed:']
[[rules.allowlists]]
stopwords = ['benign']

[[rules]]
id = "independent"
regex = 'independent:([A-Za-z0-9]+)'
`
	if err := os.WriteFile(path, []byte(rules), 0600); err != nil {
		t.Fatal(err)
	}
	f, err := New(path, Config{})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		input, want string
	}{
		{"fixture:plain:SafeWord", "fixture:plain:SafeWord"},
		{"fixture:allowed:RandomSeed9", "fixture:allowed:RandomSeed9"},
		{"fixture:plain:MixedBenign9", "fixture:plain:MixedBenign9"},
		{"fixture:plain:GlobalOnly9", "fixture:plain:[SECRET]"},
		{"fixture:plain:CanarySeed9", "fixture:plain:[SECRET]"},
		{"independent:SafeWord", "independent:[SECRET]"},
		{"independent:MixedBenign9", "independent:[SECRET]"},
	} {
		got := f.Redact(tc.input)
		if got.Redacted != tc.want || got.Hit != (tc.input != tc.want) {
			t.Errorf("allowlist scope changed %q to %q, want %q", tc.input, got.Redacted, tc.want)
		}
		if next := f.Redact(got.Redacted); next.Hit || next.Redacted != tc.want {
			t.Error("second pass changed output")
		}
	}
}

func TestContextSecretSentencePunctuation(t *testing.T) {
	tests := []struct{ input, want string }{
		{"password: fixture-pass.", "password: [SECRET]."},
		{"password: fixture-pass!?", "password: [SECRET]!?"},
		{"密码是 fixture-pass。下一句", "密码是 [SECRET]。下一句"},
		{"password: fixture-pass！", "password: [SECRET]！"},
		{"password: fixture.with.dots.", "password: [SECRET]."},
		{"password: \"fixture-pass.\"", "password: \"[SECRET]\""},
		{"password: 'fixture-pass!'.", "password: '[SECRET]'."},
		{"password: [SECRET].", "password: [SECRET]."},
		{"token: [REDACTED]!?", "token: [REDACTED]!?"},
	}
	for _, rules := range []string{"", "../../rules/gitleaks.toml"} {
		f, err := New(rules, Config{})
		if err != nil {
			t.Fatal(err)
		}
		for _, tt := range tests {
			t.Run(rules+"/"+tt.input, func(t *testing.T) {
				got := f.Redact(tt.input)
				if got.Redacted != tt.want {
					t.Fatalf("got %q, want %q", got.Redacted, tt.want)
				}
				if again := f.Redact(got.Redacted); again.Hit || again.Redacted != tt.want {
					t.Fatalf("redacted text must be idempotent: %+v", again)
				}
			})
		}
	}
}

func TestHasStrongSecretContext(t *testing.T) {
	candidate := "key" + strings.Repeat("A", 20)
	tests := []struct {
		name   string
		prefix string
		token  string
		want   bool
	}{
		{"reported_33_30", strings.Repeat(".", 26) + "api ", candidate, true},
		{"short_overlap", "api ", candidate, true},
		{"lookback_overlap", strings.Repeat(".", 80) + "api ", candidate, true},
		{"unicode_prefix", "请使用 api ", candidate, true},
		{"tab_overlap", "api\t", candidate, true},
		{"access_key_overlap", "access ", candidate, true},
		{"keyword_at_start", "", "token=" + strings.Repeat("A", 20), true},
		{"keyword_inside", "", strings.Repeat("A", 20) + "token", true},
		{"adjacent_keyword", "密码", candidate, true},
		{"assignment", "token: '", candidate, true},
		{"authorization", "Authorization: Basic ", candidate, true},
		{"path_keyword", "api_key.example.com/", candidate, false},
		{"unrelated_keyword", "token unrelated ", candidate, false},
		{"outside_lookback", "token" + strings.Repeat(" ", contextLookback), candidate, false},
		{"no_keyword", "", candidate, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			text := tt.prefix + tt.token
			if got := hasStrongSecretContext(text, len(tt.prefix), len(text)); got != tt.want {
				t.Errorf("hasStrongSecretContext(%q) = %v, want %v", text, got, tt.want)
			}
		})
	}
}

func TestRedactOverlappingSecretContext(t *testing.T) {
	for _, rules := range []string{"", "../../rules/gitleaks.toml"} {
		name := "builtin"
		if rules != "" {
			name = "gitleaks"
		}
		t.Run(name, func(t *testing.T) {
			f, err := New(rules, Config{})
			if err != nil {
				t.Fatal(err)
			}
			for _, prefix := range []string{"", strings.Repeat(".", 26), strings.Repeat(".", 80)} {
				text := prefix + "api key" + strings.Repeat("A", 20)
				result := f.Redact(text)
				if result.Hit || result.Redacted != text {
					t.Errorf("low-entropy text should be unchanged: input=%q result=%+v", text, result)
				}
			}

			text := "api keyabcDEF1234567890/xyzABC4567890=="
			result := f.Redact(text)
			if !result.Hit || strings.Contains(result.Redacted, "abcDEF1234567890/xyzABC4567890==") {
				t.Errorf("overlapping context must still redact a secret containing '/': %+v", result)
			}
		})
	}
}
