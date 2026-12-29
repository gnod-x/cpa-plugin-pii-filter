package filter

import "strings"

// RedactDiff masks syntax with equal-width spaces for detection. Offsets still
// address the original bytes, even for multiline rules or custom labels.
func (f *Filter) RedactDiff(text string) Result {
	view := []byte(text)
	start := 0
	for line := range strings.Lines(text) {
		for i := range diffMarkerLen(line) {
			view[start+i] = ' '
		}
		start += len(line)
	}
	return f.render(text, f.detect(string(view)), true)
}

func diffMarkerLen(line string) int {
	switch {
	case strings.HasPrefix(line, "------"): // Deleted PEM delimiter.
		return 1
	case strings.HasPrefix(line, "-----"): // Unprefixed PEM delimiter.
		return 0
	case strings.HasPrefix(line, "+++"), strings.HasPrefix(line, "---"):
		return 3
	case strings.HasPrefix(line, "+"), strings.HasPrefix(line, "-"), strings.HasPrefix(line, " "):
		return 1
	}
	return 0
}

// A single secret can span many patch lines. Keep the hunk's line count,
// original markers and line endings without allocating a span per line.
func writeDiffReplacement(b *strings.Builder, matched, label string) {
	first := true
	for line := range strings.Lines(matched) {
		if !first {
			marker := diffMarkerLen(line)
			b.WriteString(line[:marker])
			line = line[marker:]
		}
		first = false
		body := strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
		if body != "" {
			b.WriteString(label)
		}
		b.WriteString(line[len(body):])
	}
}
