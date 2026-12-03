package config

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// MarshalConfigYAML serializes cfg into a clean, human-readable YAML subset.
func MarshalConfigYAML(cfg *Config) ([]byte, error) {
	if cfg == nil {
		return nil, fmt.Errorf("nil config")
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	var sb strings.Builder
	writeYAMLMap(&sb, m, 0)
	return []byte(sb.String()), nil
}

func writeYAMLMap(sb *strings.Builder, m map[string]any, indent int) {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	pad := strings.Repeat(" ", indent)
	for _, k := range keys {
		v := m[k]
		switch val := v.(type) {
		case map[string]any:
			if len(val) == 0 {
				fmt.Fprintf(sb, "%s%s: {}\n", pad, k)
			} else {
				fmt.Fprintf(sb, "%s%s:\n", pad, k)
				writeYAMLMap(sb, val, indent+2)
			}
		case []any:
			if len(val) == 0 {
				fmt.Fprintf(sb, "%s%s: []\n", pad, k)
			} else {
				fmt.Fprintf(sb, "%s%s:\n", pad, k)
				for _, item := range val {
					fmt.Fprintf(sb, "%s  - %s\n", pad, formatYAMLScalar(item))
				}
			}
		default:
			fmt.Fprintf(sb, "%s%s: %s\n", pad, k, formatYAMLScalar(val))
		}
	}
}

func formatYAMLScalar(v any) string {
	switch val := v.(type) {
	case nil:
		return "null"
	case bool:
		if val {
			return "true"
		}
		return "false"
	case float64:
		if val == float64(int64(val)) {
			return strconv.FormatInt(int64(val), 10)
		}
		return strconv.FormatFloat(val, 'f', -1, 64)
	case string:
		return quoteYAMLString(val)
	default:
		return quoteYAMLString(fmt.Sprintf("%v", val))
	}
}

func quoteYAMLString(s string) string {
	if s == "" {
		return `""`
	}
	needsQuote := strings.HasPrefix(s, " ") || strings.HasSuffix(s, " ") ||
		strings.HasPrefix(s, "-") ||
		strings.ContainsAny(s, ":#{}[]&*!|>'\"%@`\n\r\t")
	if !needsQuote {
		switch strings.ToLower(s) {
		case "true", "false", "null", "~", "yes", "no", "on", "off":
			needsQuote = true
		}
	}
	if !needsQuote {
		if _, err := strconv.ParseInt(s, 10, 64); err == nil {
			needsQuote = true
		} else if _, err := strconv.ParseFloat(s, 64); err == nil {
			needsQuote = true
		}
	}
	if !needsQuote {
		return s
	}
	b, _ := json.Marshal(s)
	return string(b)
}

type yamlLine struct {
	num    int
	indent int
	text   string
}

// UnmarshalConfigYAML parses a pure-Go YAML subset into cfg, rejecting anchors, aliases, and flow objects.
func UnmarshalConfigYAML(data []byte, cfg *Config) error {
	if cfg == nil {
		return fmt.Errorf("nil config")
	}
	lines, err := tokenizeYAMLLines(string(data))
	if err != nil {
		return err
	}
	if len(lines) == 0 {
		return nil
	}
	val, nextIdx, err := parseYAMLMap(lines, 0, lines[0].indent)
	if err != nil {
		return err
	}
	if nextIdx < len(lines) {
		return fmt.Errorf("yaml line %d: unexpected trailing content %q", lines[nextIdx].num, lines[nextIdx].text)
	}
	raw, err := json.Marshal(val)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, cfg)
}

func tokenizeYAMLLines(src string) ([]yamlLine, error) {
	rawLines := strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n")
	var out []yamlLine
	seenDocStart := false
	seenDocEnd := false
	for i, raw := range rawLines {
		lineNo := i + 1
		stripped := stripYAMLComment(raw)
		trimmed := strings.TrimSpace(stripped)
		if trimmed == "" {
			continue
		}
		if trimmed == "---" {
			if seenDocStart || seenDocEnd || len(out) > 0 {
				return nil, fmt.Errorf("yaml line %d: multiple YAML documents are not supported", lineNo)
			}
			seenDocStart = true
			continue
		}
		if trimmed == "..." {
			if seenDocEnd {
				return nil, fmt.Errorf("yaml line %d: multiple YAML documents are not supported", lineNo)
			}
			seenDocEnd = true
			continue
		}
		if seenDocEnd {
			return nil, fmt.Errorf("yaml line %d: unexpected content after YAML document end marker '...'", lineNo)
		}
		indent := 0
		for indent < len(stripped) {
			if stripped[indent] == ' ' {
				indent++
				continue
			}
			if stripped[indent] == '\t' {
				return nil, fmt.Errorf("yaml line %d: tabs are not allowed for indentation", lineNo)
			}
			break
		}
		text := strings.TrimSpace(stripped[indent:])
		out = append(out, yamlLine{num: lineNo, indent: indent, text: text})
	}
	return out, nil
}

func stripYAMLComment(line string) string {
	inSingle := false
	inDouble := false
	escaped := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if escaped {
			escaped = false
			continue
		}
		if inDouble && c == '\\' {
			escaped = true
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if c == '#' && !inSingle && !inDouble {
			if i == 0 || line[i-1] == ' ' || line[i-1] == '\t' {
				return line[:i]
			}
		}
	}
	return line
}

func parseYAMLMap(lines []yamlLine, idx int, expectedIndent int) (map[string]any, int, error) {
	result := make(map[string]any)
	for idx < len(lines) {
		ln := lines[idx]
		if ln.indent < expectedIndent {
			break
		}
		if ln.indent > expectedIndent {
			return nil, idx, fmt.Errorf("yaml line %d: unexpected indentation %d (expected %d)", ln.num, ln.indent, expectedIndent)
		}
		if strings.HasPrefix(ln.text, "- ") || ln.text == "-" {
			return nil, idx, fmt.Errorf("yaml line %d: unexpected sequence item in map", ln.num)
		}

		colonIdx := findYAMLKeyColon(ln.text)
		if colonIdx < 0 {
			return nil, idx, fmt.Errorf("yaml line %d: expected key: value, got %q", ln.num, ln.text)
		}
		key := strings.TrimSpace(ln.text[:colonIdx])
		key = unquoteKey(key)
		if key == "" || key == "<<" {
			return nil, idx, fmt.Errorf("yaml line %d: unsupported key %q", ln.num, key)
		}
		rest := strings.TrimSpace(ln.text[colonIdx+1:])
		idx++

		if rest == "" {
			if idx < len(lines) && lines[idx].indent > expectedIndent {
				childIndent := lines[idx].indent
				if strings.HasPrefix(lines[idx].text, "- ") || lines[idx].text == "-" {
					listVal, next, err := parseYAMLList(lines, idx, childIndent)
					if err != nil {
						return nil, next, err
					}
					result[key] = listVal
					idx = next
				} else {
					subMap, next, err := parseYAMLMap(lines, idx, childIndent)
					if err != nil {
						return nil, next, err
					}
					result[key] = subMap
					idx = next
				}
			} else {
				result[key] = map[string]any{}
			}
			continue
		}

		if rest == "[]" {
			result[key] = []any{}
			continue
		}
		if rest == "{}" {
			result[key] = map[string]any{}
			continue
		}
		val, err := parseYAMLScalar(ln.num, rest)
		if err != nil {
			return nil, idx, err
		}
		result[key] = val
	}
	return result, idx, nil
}

func parseYAMLList(lines []yamlLine, idx int, expectedIndent int) ([]any, int, error) {
	var out []any
	for idx < len(lines) {
		ln := lines[idx]
		if ln.indent < expectedIndent {
			break
		}
		if ln.indent > expectedIndent {
			return nil, idx, fmt.Errorf("yaml line %d: unexpected list indentation", ln.num)
		}
		if !strings.HasPrefix(ln.text, "- ") && ln.text != "-" {
			break
		}
		itemText := strings.TrimSpace(strings.TrimPrefix(ln.text, "-"))
		if itemText == "" {
			return nil, idx, fmt.Errorf("yaml line %d: empty list item not supported", ln.num)
		}
		val, err := parseYAMLScalar(ln.num, itemText)
		if err != nil {
			return nil, idx, err
		}
		out = append(out, val)
		idx++
	}
	return out, idx, nil
}

func findYAMLKeyColon(text string) int {
	inSingle := false
	inDouble := false
	escaped := false
	for i := 0; i < len(text); i++ {
		c := text[i]
		if escaped {
			escaped = false
			continue
		}
		if inDouble && c == '\\' {
			escaped = true
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
		} else if c == '\'' && !inDouble {
			inSingle = !inSingle
		} else if c == ':' && !inSingle && !inDouble {
			if i+1 == len(text) || text[i+1] == ' ' || text[i+1] == '\t' {
				return i
			}
		}
	}
	return -1
}

func unquoteKey(k string) string {
	if len(k) >= 2 && ((k[0] == '"' && k[len(k)-1] == '"') || (k[0] == '\'' && k[len(k)-1] == '\'')) {
		return k[1 : len(k)-1]
	}
	return k
}

func parseYAMLScalar(lineNo int, s string) (any, error) {
	if len(s) == 0 {
		return "", nil
	}
	// Reject unsupported YAML features explicitly.
	if strings.HasPrefix(s, "&") || strings.HasPrefix(s, "*") || strings.HasPrefix(s, "{") || strings.HasPrefix(s, "[") {
		return nil, fmt.Errorf("yaml line %d: unsupported YAML syntax %q", lineNo, s)
	}
	if strings.HasPrefix(s, "|") || strings.HasPrefix(s, ">") {
		return nil, fmt.Errorf("yaml line %d: unsupported YAML block scalar %q", lineNo, s)
	}
	if strings.HasPrefix(s, `"`) {
		if len(s) < 2 || !strings.HasSuffix(s, `"`) {
			return nil, fmt.Errorf("yaml line %d: unclosed double-quoted string", lineNo)
		}
		var out string
		if err := json.Unmarshal([]byte(s), &out); err != nil {
			return nil, fmt.Errorf("yaml line %d: invalid double-quoted string: %w", lineNo, err)
		}
		return out, nil
	}
	if strings.HasPrefix(s, `'`) {
		if len(s) < 2 || !strings.HasSuffix(s, `'`) {
			return nil, fmt.Errorf("yaml line %d: unclosed single-quoted string", lineNo)
		}
		inner := s[1 : len(s)-1]
		var b strings.Builder
		b.Grow(len(inner))
		for i := 0; i < len(inner); i++ {
			if inner[i] == '\'' {
				if i+1 >= len(inner) || inner[i+1] != '\'' {
					return nil, fmt.Errorf("yaml line %d: unescaped single quote in string", lineNo)
				}
				b.WriteByte('\'')
				i++
				continue
			}
			b.WriteByte(inner[i])
		}
		return b.String(), nil
	}
	switch s {
	case "true", "True", "TRUE":
		return true, nil
	case "false", "False", "FALSE":
		return false, nil
	case "null", "Null", "NULL", "~":
		return nil, nil
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		return n, nil
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil {
		return f, nil
	}
	return s, nil
}
