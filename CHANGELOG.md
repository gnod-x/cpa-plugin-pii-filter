# Changelog

## 0.4.2-local.4

- Apply rule-level Gitleaks allowlists while preserving redaction of credential-shaped AWS access IDs and keys that contain common words. Ignore global allowlists.
- Preserve shell working-directory mounts, code interpolation and common type annotations. Keep query parameters and surrounding delimiters outside unquoted secret spans.

## 0.4.2-local.3

- Validate bank cards against issuer IIN, supported lengths, Luhn, and standard digit grouping.
- Validate Chinese identity cards under GB 11643, including birth date, provincial region, and check digit.
- Scan additional Responses tool fields for `web_search_call`, `local_shell_call*`, `shell_call*`, `apply_patch_call*`, `tool_search_call`, and `mcp_call`.
- Redact multiline patch diffs and use a separate cache key for diff content.
- Mask untrusted structured-tool object keys in redaction log paths and bound logged path samples.

- Add opt-in `redact_tool_data` scanning for unsigned structured tool arguments and results across supported Chat, Responses, Claude, and Gemini payloads. Preserve tool names, call IDs, JSON keys, and numeric/boolean values; leave signature-bound and opaque content unchanged.
- Scan custom tool output (string and text parts) and Agent text fields.
- Redact complete quoted credentials, explicit Bearer UUID/hash values and short PIN assignments.
- Union overlapping spans; preserve credential-reference expressions and assignment names.
- Match placeholder exemptions exactly and cover repeat-scan counterexamples.
- Add exact IP exemptions, per-runtime soft memory targets and serialized scan phases.
- Invalidate body digests when a request changes.

## 0.4.1

- Add a bounded SHA-256 LRU cache for large text fields without retaining raw input.
- Make existing redaction placeholders idempotent and avoid no-op body edits.
- Preserve sentence punctuation outside unquoted secret values in contextual and Gitleaks rules.
- Keep quoted punctuation inside the secret span and retain UTF-8-safe redaction behavior.
- Add regression coverage for the C ABI, Chat/Responses interception, cache boundaries, and punctuation.
- Move the module and plugin source metadata to `gnod-x/cpa-plugin-pii-filter`.

## 0.4.0

- Rename the plugin to `pii-filter` and update the CLIProxyAPI v8 integration.
- Add multilingual PII detection, in-place JSON edits, and embedded Gitleaks rules.
