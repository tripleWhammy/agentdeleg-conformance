package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"reflect"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

var (
	envName   = regexp.MustCompile(`^[A-Z_][A-Z0-9_]*$`)
	errorLine = regexp.MustCompile(`line [0-9]+`)
)

// decode is phase 1: bytes to a Target that holds only declared keys with values of the right type.
func decode(data []byte) (*Target, error) {
	if len(data) > MaxFileBytes {
		return nil, fmt.Errorf("config: target file is larger than %d bytes", MaxFileBytes)
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := dec.Decode(&doc); errors.Is(err, io.EOF) {
		return nil, errors.New("config: target file is empty")
	} else if err != nil {
		return nil, yamlError("invalid YAML", err)
	}
	var next yaml.Node
	if err := dec.Decode(&next); err == nil {
		return nil, errors.New("config: target file holds more than one YAML document")
	} else if !errors.Is(err, io.EOF) {
		return nil, yamlError("invalid YAML", err)
	}
	if len(doc.Content) != 1 || resolve(doc.Content[0]).Kind != yaml.MappingNode {
		return nil, errors.New("config: the top level of the target file is not a mapping")
	}
	root := doc.Content[0]

	// The library decodes first: it refuses duplicate keys and excessive aliasing, which bounds
	// the two walks below. It ignores unknown keys, and is lenient about some types.
	var t Target
	if err := root.Decode(&t); err != nil {
		return nil, yamlError("invalid target file", err)
	}
	typ := reflect.TypeOf(t)
	if err := checkTypes(root, typ, ""); err != nil {
		return nil, err
	}
	if err := checkKeys(root, typ, ""); err != nil {
		return nil, err
	}
	return &t, nil
}

// yamlError keeps only the line number of a library error: its text can quote the file, and the
// quoted part can be a secret (an unquoted password that starts with "*" reads as an alias).
func yamlError(what string, err error) error {
	if line := errorLine.FindString(err.Error()); line != "" {
		return fmt.Errorf("config: %s at %s", what, line)
	}
	return fmt.Errorf("config: %s", what)
}

func resolve(n *yaml.Node) *yaml.Node {
	for n.Kind == yaml.AliasNode && n.Alias != nil {
		n = n.Alias
	}
	return n
}

func join(path, key string) string {
	if path == "" {
		return key
	}
	return path + "." + key
}

// childType returns the type declared for key in a mapping that decodes into typ.
func childType(typ reflect.Type, key string) (reflect.Type, bool) {
	if typ.Kind() == reflect.Map {
		return typ.Elem(), true
	}
	for i := range typ.NumField() {
		f := typ.Field(i)
		if name, _, _ := strings.Cut(f.Tag.Get("yaml"), ","); name == key {
			return f.Type, true
		}
	}
	return nil, false
}

// checkTypes rejects a value of the wrong YAML type under any declared key.
func checkTypes(n *yaml.Node, typ reflect.Type, path string) error {
	n = resolve(n)
	null := n.Kind == yaml.ScalarNode && n.ShortTag() == "!!null"
	if typ.Kind() == reflect.Pointer {
		typ = typ.Elem()
	}
	var want string
	switch typ.Kind() {
	case reflect.Struct, reflect.Map:
		if n.Kind == yaml.MappingNode {
			for i := 0; i+1 < len(n.Content); i += 2 {
				key := resolve(n.Content[i]).Value
				if child, ok := childType(typ, key); ok {
					if err := checkTypes(n.Content[i+1], child, join(path, key)); err != nil {
						return err
					}
				}
			}
			return nil
		}
		want = "a mapping"
	case reflect.Slice:
		if n.Kind == yaml.SequenceNode {
			for i, item := range n.Content {
				// The library drops a null list item, which would shift the later indexes.
				if v := resolve(item); v.Kind != yaml.ScalarNode || v.ShortTag() == "!!null" {
					return wrongType(v, fmt.Sprintf("%s[%d]", path, i), "text")
				}
			}
			return nil
		}
		want = "a list"
	case reflect.Bool:
		if n.Kind == yaml.ScalarNode && n.ShortTag() == "!!bool" {
			return nil
		}
		want = "a boolean"
	case reflect.Int:
		if n.Kind == yaml.ScalarNode && n.ShortTag() == "!!int" {
			return nil
		}
		want = "an integer"
	default:
		if n.Kind == yaml.ScalarNode {
			return nil
		}
		want = "text"
	}
	if null {
		return nil
	}
	return wrongType(n, path, want)
}

func wrongType(n *yaml.Node, path, want string) error {
	return fmt.Errorf("config: %s: line %d: the value must be %s", path, n.Line, want)
}

// checkKeys reports, in file order, the first literal secret or undeclared key.
func checkKeys(n *yaml.Node, typ reflect.Type, path string) error {
	n = resolve(n)
	if typ.Kind() == reflect.Pointer {
		typ = typ.Elem()
	}
	if n.Kind != yaml.MappingNode || (typ.Kind() != reflect.Struct && typ.Kind() != reflect.Map) {
		return nil
	}
	credential := typ == reflect.TypeOf(Client{}) || typ == reflect.TypeOf(User{})
	for i := 0; i+1 < len(n.Content); i += 2 {
		key, value := resolve(n.Content[i]).Value, n.Content[i+1]
		field := join(path, key)
		child, declared := childType(typ, key)
		if credential {
			switch {
			case key == "secret_env" || key == "password_env":
				if declared && !isEnvName(value) {
					return &Error{Field: field, Reason: "must be the name of an environment variable", Err: ErrLiteralSecret}
				}
			case strings.Contains(key, "secret") || strings.Contains(key, "password"):
				return &Error{Field: field, Reason: "secrets are named by environment variable, never written in the file", Err: ErrLiteralSecret}
			}
		}
		if !declared {
			return &Error{Field: field, Reason: "unknown key"}
		}
		if err := checkKeys(value, child, field); err != nil {
			return err
		}
	}
	return nil
}

// isEnvName accepts an empty value: validation reports it as missing.
func isEnvName(n *yaml.Node) bool {
	var s string
	if err := resolve(n).Decode(&s); err != nil {
		return false
	}
	return s == "" || envName.MatchString(s)
}
