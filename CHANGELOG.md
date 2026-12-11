# Changelog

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
