package config

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// EnvEntry represents a single parsed key-value pair from a .env file.
type EnvEntry struct {
	Key   string
	Value string
}

// ParseEnvFile reads and parses a .env file from disk while preserving key order.
func ParseEnvFile(path string) ([]EnvEntry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var entries []EnvEntry
	seen := make(map[string]int)

	scanner := bufio.NewScanner(f)
	// Allow long secrets/certificates in .env lines (up to 1 MiB).
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		if strings.HasPrefix(line, "export ") {
			line = strings.TrimSpace(strings.TrimPrefix(line, "export "))
		}

		eqIdx := strings.IndexByte(line, '=')
		if eqIdx <= 0 {
			return nil, fmt.Errorf("%s:%d: invalid env line (missing '=')", path, lineNum)
		}

		key := strings.TrimSpace(line[:eqIdx])
		rawVal := strings.TrimSpace(line[eqIdx+1:])
		val, err := parseEnvValue(rawVal)
		if err != nil {
			return nil, fmt.Errorf("%s:%d (%s): %w", path, lineNum, key, err)
		}

		if idx, exists := seen[key]; exists {
			entries[idx].Value = val
		} else {
			seen[key] = len(entries)
			entries = append(entries, EnvEntry{Key: key, Value: val})
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return entries, nil
}

func parseEnvValue(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}

	switch raw[0] {
	case '\'':
		end := strings.IndexByte(raw[1:], '\'')
		if end < 0 {
			return "", fmt.Errorf("unterminated single-quoted value")
		}
		return raw[1 : 1+end], nil

	case '"':
		// Find the closing unescaped double quote so trailing inline comments are ignored.
		escaped := false
		for i := 1; i < len(raw); i++ {
			if escaped {
				escaped = false
				continue
			}
			if raw[i] == '\\' {
				escaped = true
				continue
			}
			if raw[i] == '"' {
				unquoted, err := strconv.Unquote(raw[:i+1])
				if err != nil {
					return raw[1:i], nil
				}
				return unquoted, nil
			}
		}
		return "", fmt.Errorf("unterminated double-quoted value")

	default:
		// Strip inline comments only when preceded by whitespace (e.g., VAL=abc # comment).
		for i := 0; i < len(raw); i++ {
			if raw[i] == '#' && i > 0 && (raw[i-1] == ' ' || raw[i-1] == '\t') {
				return strings.TrimSpace(raw[:i]), nil
			}
		}
		return strings.TrimSpace(raw), nil
	}
}
