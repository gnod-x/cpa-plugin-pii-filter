package main

import (
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

var pluginVersion = "0.4.2-local.4"

// buildPlugin parses the config and compiles the filter. pluginDir is only
// set by hosts that send plugin_dir; it anchors relative gitleaks_toml paths.
func buildPlugin(configYAML []byte, pluginDir string) (pluginapi.Plugin, error) {
	cfg, errParse := parseConfig(configYAML)
	if errParse != nil {
		return pluginapi.Plugin{}, errParse
	}

	p := &privacyFilterPlugin{
		cfg:       cfg,
		pluginDir: pluginDir,
		cache:     newRedactionCache(),
	}

	f, errFilter := newFilter(pluginDir, cfg)
	if errFilter != nil {
		return pluginapi.Plugin{}, errFilter
	}
	p.filter = f

	return pluginapi.Plugin{
		Metadata: pluginMetadata(),
		Capabilities: pluginapi.Capabilities{
			RequestInterceptor:     p,
			RequestLifecyclePlugin: p,
		},
	}, nil
}

func pluginMetadata() pluginapi.Metadata {
	return pluginapi.Metadata{
		Name:             pluginName,
		Version:          pluginVersion,
		Author:           "gnod-x",
		GitHubRepository: "https://github.com/gnod-x/cpa-plugin-pii-filter",
		ConfigFields: []pluginapi.ConfigField{
			{Name: "redact_tool_data", Type: pluginapi.ConfigFieldTypeBoolean, Default: false, Description: "Scan string leaves in unsigned tool arguments/results. Preserve keys, IDs, numeric types, signatures and image/file data."},
			{Name: "memory_limit_mib", Type: pluginapi.ConfigFieldTypeInteger, Default: 0, Description: "Soft memory target for this plugin's Go runtime; zero restores its startup setting. Does not cap container RSS."},
			{Name: "allowed_ips", Type: pluginapi.ConfigFieldTypeArray, Default: []string{}, Description: "Exact infrastructure IP addresses to keep in text; no CIDR ranges. Explicit credentials still redact."},
			{
				Name:        "gitleaks_toml",
				Type:        pluginapi.ConfigFieldTypeString,
				Description: "Path to a gitleaks.toml rules file (absolute, ~/..., or relative to the CLIProxyAPI working directory). Empty uses the embedded rules.",
			},
			{
				Name:        "replacement",
				Type:        pluginapi.ConfigFieldTypeString,
				Description: "Global redaction label. Unset uses built-in labels; per-type labels take precedence.",
			},
			{
				Name:        "replacement_labels",
				Type:        pluginapi.ConfigFieldTypeObject,
				Description: "Redaction labels keyed by entity type ID (email, secret, phone, id, iban, bank_card, ip, dob, or future types).",
			},
			{
				Name:        "skip_models",
				Type:        pluginapi.ConfigFieldTypeArray,
				Description: "Model names to skip redaction for.",
			},
			{
				Name:        "skip_formats",
				Type:        pluginapi.ConfigFieldTypeArray,
				Description: "Source format names to skip redaction for.",
			},
		},
	}
}
