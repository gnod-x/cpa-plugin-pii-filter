// Package filter 在文本进入 LLM 前过滤掉 PII 与密钥。
//
// 纯正则、无模型、O(n)。Filter 编译一次后可并发安全地重复使用。
// 既可被网关直接 import 调用 filter.Redact，也可由 cmd/ 下的 HTTP/gRPC 服务包装。
package filter

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

// Entity 是一个被脱敏的命中项。Type 是稳定的开放类型 ID，Start/End 为 UTF-8 字节偏移。
type Entity struct {
	Type  string `json:"type"`
	Start int    `json:"start"`
	End   int    `json:"end"`
	Text  string `json:"text"`
}

// Result 是一次脱敏的结果。
type Result struct {
	Redacted string   `json:"redacted"`
	Hit      bool     `json:"hit"`
	Count    int      `json:"count"`
	Entities []Entity `json:"entities"`
}

// Config 配置替换文本。按类型指定的标签优先于全局标签，最后使用默认标签。
// Replacement 为空表示使用默认标签；ReplacementLabels 接受任意非空类型 ID。
type Config struct {
	Replacement       string
	ReplacementLabels map[string]string
	AllowedIPs        []string
}

// span 是各检测层内部产出的区间。
type span struct {
	start, end   int
	entityType   string
	defaultLabel string
}

// Filter 持有编译好的规则。创建后只读，可并发安全地复用。
type Filter struct {
	secrets           *secretDetector
	replacement       string
	replacementLabels map[string]string
	allowedIPs        map[netip.Addr]bool
}

// New 创建一个 Filter。gitleaksTOML 为 gitleaks 规则文件路径；
// 传空字符串则只用内置兜底规则。规则或替换配置无效时返回 error。
func New(gitleaksTOML string, cfg Config) (*Filter, error) {
	if cfg.Replacement != "" && strings.TrimSpace(cfg.Replacement) == "" {
		return nil, fmt.Errorf("replacement must not be whitespace-only")
	}
	var labels map[string]string
	if len(cfg.ReplacementLabels) != 0 {
		labels = make(map[string]string, len(cfg.ReplacementLabels))
		for entityType, label := range cfg.ReplacementLabels {
			if entityType == "" || strings.TrimSpace(entityType) != entityType {
				return nil, fmt.Errorf("replacement_labels key %q must be nonempty without edge whitespace", entityType)
			}
			if strings.TrimSpace(label) == "" {
				return nil, fmt.Errorf("replacement_labels[%q] must be nonempty and not whitespace-only", entityType)
			}
			labels[entityType] = label
		}
	}
	sd, err := newSecretDetector(gitleaksTOML)
	if err != nil {
		return nil, err
	}
	sd.redactedLabels = make(map[string]bool)
	for _, label := range []string{"[SECRET]", "[EMAIL]", "[PHONE]", "[ID]", "[IP]", "[BANK_CARD]", "[IBAN]", "[DOB]", "[REDACTED]", cfg.Replacement} {
		if label != "" {
			sd.redactedLabels[normalizeRedactedLabel(label)] = true
		}
	}
	for _, label := range labels {
		sd.redactedLabels[normalizeRedactedLabel(label)] = true
	}
	allowedIPs := make(map[netip.Addr]bool, len(cfg.AllowedIPs))
	for _, value := range cfg.AllowedIPs {
		addr, err := netip.ParseAddr(value)
		if err != nil {
			return nil, fmt.Errorf("allowed_ips requires exact IP addresses")
		}
		allowedIPs[addr.Unmap()] = true
	}
	return &Filter{secrets: sd, replacement: cfg.Replacement, replacementLabels: labels, allowedIPs: allowedIPs}, nil
}

// Stats 返回已加载的规则数，以及因语法不兼容被跳过的规则数。
func (f *Filter) Stats() (rules, skipped int) {
	return len(f.secrets.rules), f.secrets.skipped
}

// Redact 检测并脱敏文本。并发安全。
func (f *Filter) Redact(text string) Result {
	return f.render(text, f.detect(text), false)
}

func (f *Filter) detect(text string) []span {
	var spans []span
	for _, s := range detectPII(text) {
		if s.entityType == "ip" {
			if addr, err := netip.ParseAddr(text[s.start:s.end]); err == nil && f.allowedIPs[addr.Unmap()] {
				continue
			}
		}
		spans = append(spans, s)
	}
	spans = append(spans, f.secrets.detect(text)...) // 密钥 / 凭证

	return mergeSpans(spans)
}

// render 单遍重建文本与实体；merged 已按起点升序且互不重叠。
func (f *Filter) render(text string, merged []span, diff bool) Result {
	if len(merged) == 0 {
		return Result{Redacted: text, Entities: []Entity{}}
	}
	var b strings.Builder
	entities := make([]Entity, len(merged))
	prev := 0
	for i, s := range merged {
		label := s.defaultLabel
		if f.replacement != "" {
			label = f.replacement
		}
		if f.replacementLabels != nil {
			if custom, ok := f.replacementLabels[s.entityType]; ok {
				label = custom
			}
		}
		b.WriteString(text[prev:s.start])
		if diff {
			writeDiffReplacement(&b, text[s.start:s.end], label)
		} else {
			b.WriteString(label)
		}
		entities[i] = Entity{Type: s.entityType, Start: s.start, End: s.end, Text: text[s.start:s.end]}
		prev = s.end
	}
	b.WriteString(text[prev:])
	redacted := b.String()
	if redacted == text {
		return Result{Redacted: text, Entities: []Entity{}}
	}
	return Result{
		Redacted: redacted,
		Hit:      true,
		Count:    len(merged),
		Entities: entities,
	}
}

// mergeSpans unions overlaps so one detector cannot leave another detector's
// credential suffix exposed. Secret labels take precedence over PII labels.
func mergeSpans(spans []span) []span {
	valid := spans[:0]
	for _, s := range spans {
		if s.start >= 0 && s.start < s.end {
			valid = append(valid, s)
		}
	}
	sort.SliceStable(valid, func(i, j int) bool {
		if valid[i].start != valid[j].start {
			return valid[i].start < valid[j].start
		}
		return valid[i].end > valid[j].end
	})
	merged := valid[:0]
	for _, s := range valid {
		if len(merged) == 0 || s.start >= merged[len(merged)-1].end {
			merged = append(merged, s)
		} else {
			last := &merged[len(merged)-1]
			last.end = max(last.end, s.end)
			if s.entityType == "secret" {
				last.entityType, last.defaultLabel = s.entityType, s.defaultLabel
			}
		}
	}
	return merged
}
