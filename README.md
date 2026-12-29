# CPA Plugin PII Filter

English | [Español](README.es.md)

A native privacy filter plugin for CLIProxyAPI v8. It intercepts model requests, detects sensitive text, and redacts it
before the request is forwarded to an upstream provider. Version `0.4.2-local.4` preserves common identifiers,
shell mounts and code placeholders while redacting credential values. Log paths mask untrusted structured-tool keys
and use bounded path samples. With `redact_tool_data: true`, it also scans supported unsigned
structured tool arguments and results while preserving tool identity and scalar types.

## About this fork

This gnod-x fork builds on [helixnebulatech/cpa-plugin-pii-filter](https://github.com/helixnebulatech/cpa-plugin-pii-filter)
v0.4.0, which derives from rheodev/cpa-plugin-privacyfilter v0.3.0.
Unreleased changes cover custom tool outputs, complete quoted credentials, overlap unions, exact IP exemptions and optional memory targets. Version 0.4.1 added a bounded text cache, placeholder idempotence, and sentence
punctuation fixes; see [CHANGELOG.md](CHANGELOG.md). Earlier features include:

- **New plugin ID `pii-filter`** (was `privacyfilter`). The library is now `pii-filter.so` / `.dylib` / `.dll` and the
  config block is `plugins.configs.pii-filter`. Migrating: delete the old `privacyfilter` library and rename its config
  block, otherwise both plugins load and redact twice.

- **CLIProxyAPI v8.** Built against the plugin SDK `github.com/router-for-me/CLIProxyAPI/v8` v8.0.49 (was v7 with
  schema 1). The plugin registers with the schema version the host announces, capped at schema 10.
- **In-place body edits.** On schema 8+ hosts the plugin returns `body_edits` that replace only the redacted JSON
  strings. Key order, large numbers, and whitespace reach the upstream unchanged (v0.3.0 re-serialized the whole body,
  which reordered keys and rounded integers above 2^53). Bodies with duplicate keys are normalized first so PII cannot
  hide in a shadowed key.
- **Spanish and English PII.** Upstream only covered Chinese phone and ID formats. Added DNI/NIE, Spanish, US, and
  international phones, US SSN, IBAN, grouped card numbers, IPv6, dates of birth, passport and social security numbers,
  and Spanish/English password phrasing (`contraseña es X`, `password is X`, `PIN: X`).
- **Detection fixes.** Weak but explicitly labelled passwords (`password: secret`) are now redacted. Emails are no
  longer skipped just because "ssh" appears earlier on the line. Gitleaks rules without `secretGroup` keep the key name
  (`password: secret` instead of `[SECRET]`).
- **Rules path.** Upstream looked for `rules/gitleaks.toml` and relative paths next to the library, but CLIProxyAPI v8
  loads plugins from a temporary shadow copy, so they were never found. `gitleaks_toml` now accepts absolute, `~/`,
  or working-directory-relative paths; empty means the embedded rules.
- **Self-contained.** The detection engine is vendored into `internal/filter` (MIT, from
  [packyme/privacy-filter](https://github.com/packyme/privacy-filter) via
  [rheodev/privacy-filter](https://github.com/rheodev/privacy-filter)).

## What It Does

When CLIProxyAPI receives a request, this plugin scans supported text fields before the request leaves the local
process. If sensitive content is found, the request body is rewritten with redacted placeholders.

Typical use cases:

- Prevent accidental leakage of API keys and tokens
- Remove personal contact information before sending prompts to models
- Apply Gitleaks-style secret detection to LLM traffic
- Keep filtering local to the CLIProxyAPI plugin pipeline

## Features

- Request interceptor for the CLIProxyAPI plugin runtime
- Redacts emails, phone numbers, national IDs, IBANs, cards, IPs, dates of birth, passwords, secrets, private keys, and
  similar sensitive data in English, Spanish, and Chinese (see [Detected data](#detected-data))
- Uses built-in Gitleaks rules from `rules/gitleaks.toml`
- Supports custom Gitleaks rule files
- Handles OpenAI Chat / Completions, OpenAI Responses, Claude, Gemini, and Gemini CLI request bodies
- Can skip filtering by model name or source format
- Builds as a native shared library for Linux, macOS, and Windows

## Requirements

- Go 1.26.10+
- CLIProxyAPI v8 (schema 8+ for in-place body edits; older hosts get a full rewritten body)
- CGO enabled
- `make`

## Build

Clone and build the plugin:

```bash
git clone https://github.com/gnod-x/cpa-plugin-pii-filter.git
cd cpa-plugin-pii-filter

make build
```

The default build writes the shared library to the repository root:

- Linux: `pii-filter.so`
- macOS: `pii-filter.dylib`
- Windows: `pii-filter.dll`

Build for a specific platform:

```bash
GOOS=linux GOARCH=amd64 make build
GOOS=darwin GOARCH=arm64 make build
GOOS=windows GOARCH=amd64 make build
```

Use `BUILD_DIR` to place build output elsewhere:

```bash
BUILD_DIR=dist make build
```

## Use with CLIProxyAPI

Place the shared library in your CLIProxyAPI plugin directory. The gitleaks
rules are embedded in the binary, so no extra files are required:

```text
pii-filter/
└── pii-filter.so        # or pii-filter.dylib / pii-filter.dll
```

Then enable the `pii-filter` plugin in CLIProxyAPI.

Plugin metadata:

- Name: `pii-filter`
- Capability: `RequestInterceptor`
- Author: `gnod-x`

## Configuration

The plugin is configured inside CLIProxyAPI's main config file (`config.yaml`).
Under `plugins.configs.<id>`, the host-owned fields (`enabled`, `priority`) are
consumed by CLIProxyAPI, and the remaining YAML subtree is passed to the plugin
verbatim.

Enable the plugin:

```yaml
plugins:
  enabled: true
  dir: "plugins"
  configs:
    pii-filter:
      enabled: true
```

Enable with custom rules:

```yaml
plugins:
  enabled: true
  dir: "plugins"
  configs:
    pii-filter:
      enabled: true
      gitleaks_toml: ""        # Empty uses the embedded rules
      redact_tool_data: true # Optional scan of unsigned structured tool data
      skip_models:
        - gpt-4
      skip_formats:
        - openai
```

Plugin fields:

| Field           | Type   | Default | Description                                                                            |
|-----------------|--------|---------|----------------------------------------------------------------------------------------|
| `allowed_ips` | array | `[]` | Exact infrastructure IP addresses to preserve. CIDRs are rejected; explicit credential contexts still redact. |
| `redact_tool_data` | boolean | `false` | Opt in to scanning supported unsigned structured tool arguments and results. Tool names, IDs, keys, numbers, and booleans are preserved. |
| `memory_limit_mib` | integer | `0` | Optional soft target for this library's Go runtime. Zero restores its startup target; this is not a process RSS cap. |
| `gitleaks_toml` | string | `""`    | Custom gitleaks rule file: absolute, `~/…`, or relative to the CLIProxyAPI working directory. |
| `skip_models`   | array  | `[]`    | Models that should skip redaction.                                                     |
| `skip_formats`  | array  | `[]`    | Source formats that should skip redaction.                                             |
| `replacement`   | string | unset   | One label for every type, e.g. `"[REDACTED]"`.                                         |
| `replacement_labels` | map | `{}` | Per-type labels keyed by type ID (`email`, `phone`, `id`, `iban`, `bank_card`, `ip`, `dob`, `secret`); they win over `replacement`. |

When `gitleaks_toml` is empty the plugin uses the rules embedded in the binary at build time.
Rule-level allowlists support secret and match regex targets and stopwords. Global allowlists are ignored.
Generic API key stopwords only match the complete value. AWS access IDs with a documentation-style suffix are still redacted.

### Invalid configuration

- At startup (`plugin.register`), an invalid config makes registration fail. CLIProxyAPI logs the reason and the
  plugin is not enabled, so check `GET /v0/management/plugins` for `effective_enabled: true`.
- On a hot reload (`plugin.reconfigure`), an invalid config is rejected and the plugin **keeps redacting with the
  previous valid config**, so a typo cannot silently turn filtering off. The host log shows an error such as
  `privacy filter rejected new config, still using the previous valid config: ...` naming the bad field. Fix the
  config and save again to apply it.

### Logging

Plugin logs go through the host's `host.log` callback, so they follow CLIProxyAPI's log level, format, and output and
carry the request ID. Each interception pass that redacts something produces one line listing the JSON paths of the redacted fields, for
example `privacy filter redacted 2 field(s): messages[0].content, system`. Request text is never logged.

For structured tool payloads, untrusted object keys are replaced with `*` in log paths, and at most 12 paths are logged per interception. Values and request bodies are not included in these summaries.

## How It Works

The plugin registers a `request_interceptor` with the schema version the host announces in `plugin.register`
(capped at the SDK's schema 10). On schema 8+ hosts it answers with `body_edits`: byte-range replacements of the
redacted JSON string literals only, so key order, number formatting and whitespace reach the upstream exactly as the
client sent them. Bodies with duplicate object keys are normalized first (last key wins) and returned whole, so a
duplicate cannot smuggle text past the filter. Older hosts receive the full rewritten body.

The plugin redacts in both the before-auth and after-auth request interception hooks. Both see the client-format
body (before executor translation). The after-auth pass catches text that other plugins add later in the chain, for
example a lower-priority before-auth interceptor or a higher-priority after-auth interceptor. Supported regression cases are stable on repeat scans. Regex filtering is heuristic; arbitrary custom replacement labels or unseen text can require further review.

1. Checks `skip_models` and `skip_formats`.
2. Parses the request body as JSON.
3. Serializes the parse/scan phase to bound simultaneous heaps.
4. Redacts every supported prompt field (see the table below).
5. Edits free-form text only.
6. Replaces detected sensitive data with placeholders.
7. Leaves the request unchanged if parsing fails or no supported field is found.

Redacted fields by client format:

| Format                  | Fields                                                                                             |
|-------------------------|----------------------------------------------------------------------------------------------------|
| OpenAI Chat             | `messages[].content` (string or `text` parts)                                                      |
| OpenAI image / video    | `prompt` (string or list of strings) of image and video generation requests                        |
| OpenAI Responses        | `instructions`, `input` (string), `input[].content`, `function_call_output` / `custom_tool_call_output` `output` (string or text parts), `agent_message.text`               |
| Claude                  | `system`, `messages[].content` text blocks, `tool_result` content                                  |
| Gemini                  | `systemInstruction` / `system_instruction` and `contents[].parts[].text`                           |
| Gemini CLI              | The same Gemini fields inside the top-level `request` object                                       |

Structured tool data is opt-in. With `redact_tool_data: true`, supported OpenAI Chat/Responses, Claude, and Gemini tool
arguments and results are scanned recursively, including JSON arguments embedded as strings. Tool names, call IDs, JSON
keys, and numeric/boolean values remain unchanged. Without the option, these structures pass through untouched.

Images, files, Claude `thinking` blocks, and Gemini parts marked `thought: true` remain untouched even when the option is
enabled; their content may be opaque or bound to a `thoughtSignature`. Unknown tool schemas and non-text payloads are not
covered by this text filter.

OpenAI Completions requests are covered through `messages`: the host converts them to chat completions before
interceptors run.

Common `skip_formats` values are the host's source format names, such as `openai`, `openai-response`, `claude`,
`gemini`, `gemini-cli`, `openai-image`, and `openai-video`.

Supported request shapes include:

```json
{
  "model": "gpt-4",
  "messages": [
    {
      "role": "user",
      "content": "Email me at user@example.com"
    }
  ]
}
```

```json
{
  "model": "gpt-4",
  "input": "My GitHub token is ghp_xxx"
}
```

## Detected data

| Type ID     | Label         | What is matched                                                                                        |
|-------------|---------------|--------------------------------------------------------------------------------------------------------|
| `email`     | `[EMAIL]`     | Email addresses (not `ssh user@host` targets or `git@host:path` remotes)                               |
| `phone`     | `[PHONE]`     | Spanish (`+34 612 345 678`, `91 234 56 78`), US/Canada (`(415) 555-2671`), any `+CC …` number, China   |
| `id`        | `[ID]`        | Spanish DNI/NIE (control letter checked), US SSN (`123-45-6789`), passport and social security numbers next to a keyword, Chinese ID |
| `iban`      | `[IBAN]`      | IBANs with or without spaces (country length and mod-97 checked)                                       |
| `bank_card` | `[BANK_CARD]` | Card numbers, compact or grouped with spaces/dashes (Luhn checked)                                     |
| `ip`        | `[IP]`        | IPv4 and IPv6                                                                                          |
| `dob`       | `[DOB]`       | Dates after "fecha de nacimiento", "nacido el", "date of birth", "DOB", "born on"                      |
| `secret`    | `[SECRET]`    | Gitleaks rules, high-entropy tokens, and values after `password`/`contraseña`/`clave`/`PIN`/`token`… (`: X`, `= X`, `is X`, `es X`) |

Not detected: names, postal addresses, free-form health or financial data, obfuscated emails (`a [at] b`), and text inside
images or files. This is a regex filter, not an NER model.

## Rules

Built-in rules are embedded into the shared library at build time from:

```text
rules/gitleaks.toml
```

At runtime the plugin uses `gitleaks_toml` when it is set, and the embedded rules otherwise. A `rules/` folder next
to the library is not read: CLIProxyAPI v8 loads plugins from a temporary shadow copy, so the plugin cannot see its
install directory.

Update embedded rules and rebuild:

```bash
make update-rules
make build
```

You can also set `gitleaks_toml` to use your own rule file:

```yaml
gitleaks_toml: ~/.cli-proxy-api/gitleaks.toml
```

Relative paths are resolved from the CLIProxyAPI working directory, so prefer absolute or `~/` paths.

## Development

The local 0.4.2 build can enable `redact_tool_data` for supported unsigned structured tool payloads. It preserves
identifiers, keys, and non-string scalar values, and skips signed or opaque content. The ABI regression suite covers all
supported protocol shapes and repeat-scan behavior.

### Release `0.4.1`

The library in `dist/pii-filter.so` adds a SHA-256 LRU cache for text fields
between 4096 and 1048576 bytes. Each plugin configuration gets its own cache,
limited to 64 entries and 4 MiB of redacted text. Cache keys contain the byte
length and digest; clean entries retain no input text. A mutex protects LRU
lookups and updates.

Placeholder comparison preserves brackets and ignores surrounding quotes and
case. Existing `[SECRET]`, `[REDACTED]`, built-in labels and configured replacement
labels remain unchanged. Bare values such as `password: secret` and
`token: "email"` are still redacted. Unchanged results produce no body edits or
redaction log in either request hook.

Sentence punctuation is preserved for unquoted credentials in both contextual
and Gitleaks rules. Punctuation inside matching quotes remains part of the
credential and is redacted; internal dots do not expose a suffix. Already
redacted labels followed by punctuation remain idempotent.

The release test suite covers the bounded cache, placeholder idempotence,
sentence punctuation, Chat/Responses interception, and in-place body edits. It
does not include production configuration, request logs, credentials, or
external model calls.

Builds require Go 1.26.10+ and CGO. Run `go test ./...`, `go vet ./...`, and
`make build VERSION=0.4.1`. Create the matching `v0.4.1` tag to publish the
platform library archives through GitHub Actions.

Common commands:

```bash
go test ./...
make build
make clean
```

Main files:

```text
main.go                 Plugin metadata and build entry
abi.go                  CLIProxyAPI plugin ABI adapter
interceptor.go          Request interception and redaction logic
jsonspan.go             JSON parser that keeps string byte offsets for body edits
config.go               YAML configuration parsing
rules/gitleaks.toml     Built-in detection rules
```

`internal/filter` holds the detection engine (`pii.go`, `pii_intl.go` for Spanish/English, `secrets.go`).

## Credits

- Original plugin: [rheodev/cpa-plugin-privacyfilter](https://github.com/rheodev/cpa-plugin-privacyfilter)
- Core filtering logic: [packyme/privacy-filter](https://github.com/packyme/privacy-filter)
- Plugin runtime: [router-for-me/CLIProxyAPI](https://github.com/router-for-me/CLIProxyAPI)

## Licenses

The plugin retains upstream MIT notices. See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)
for dependency licenses. Download the separate license bundle alongside the
single-library platform ZIP when redistributing the plugin.
