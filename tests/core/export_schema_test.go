package core_test

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// A small JSON Schema (draft-07 subset) validator, enough for the SARIF and
// CycloneDX schemas kept in docs/third_party. It is strict about itself: a
// keyword it does not implement fails the test instead of being skipped.
type exportSchemas struct {
	files map[string]map[string]any // by file name
}

var exportAnnotations = []string{
	"$schema", "$id", "id", "$comment", "title", "description", "default", "examples", "definitions",
	"meta:enum", "format", "deprecated",
}

func exportLoadSchema(t *testing.T, paths ...string) *exportSchemas {
	t.Helper()
	s := &exportSchemas{files: map[string]map[string]any{}}
	for _, p := range paths {
		data, err := os.ReadFile(filepath.Join("..", "..", "docs", "third_party", filepath.FromSlash(p)))
		if err != nil {
			t.Fatal(err)
		}
		var v map[string]any
		if err := json.Unmarshal(data, &v); err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		s.files[filepath.Base(p)] = v
	}
	return s
}

func (s *exportSchemas) validate(file string, schema map[string]any, v any, at string) []string {
	var errs []string
	fail := func(format string, args ...any) { errs = append(errs, at+": "+fmt.Sprintf(format, args...)) }
	if ref, ok := schema["$ref"].(string); ok {
		name, pointer, _ := strings.Cut(ref, "#")
		if name == "" {
			name = file
		}
		target := s.files[name]
		if target == nil {
			return []string{at + ": schema " + name + " is not available for $ref " + ref}
		}
		for _, part := range strings.Split(strings.Trim(pointer, "/"), "/") {
			if part == "" {
				continue
			}
			target, _ = target[part].(map[string]any)
			if target == nil {
				return []string{at + ": bad $ref " + ref}
			}
		}
		return s.validate(name, target, v, at)
	}
	keys := make([]string, 0, len(schema))
	for k := range schema {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	obj, isObj := v.(map[string]any)
	arr, isArr := v.([]any)
	str, isStr := v.(string)
	num, isNum := v.(float64)
	for _, k := range keys {
		want := schema[k]
		switch k {
		case "type":
			types, ok := want.([]any)
			if !ok {
				types = []any{want}
			}
			match := false
			for _, ty := range types {
				switch ty {
				case "object":
					match = match || isObj
				case "array":
					match = match || isArr
				case "string":
					match = match || isStr
				case "number":
					match = match || isNum
				case "integer":
					match = match || (isNum && num == math.Trunc(num))
				case "boolean":
					_, b := v.(bool)
					match = match || b
				case "null":
					match = match || v == nil
				}
			}
			if !match {
				fail("is not of type %v", want)
			}
		case "enum":
			if !slices.ContainsFunc(want.([]any), func(x any) bool { return reflect.DeepEqual(x, v) }) {
				fail("%v is not an allowed value", v)
			}
		case "const":
			if !reflect.DeepEqual(want, v) {
				fail("must be %v", want)
			}
		case "required":
			for _, r := range want.([]any) {
				if _, ok := obj[r.(string)]; isObj && !ok {
					fail("misses %q", r)
				}
			}
		case "properties":
			for name, sub := range want.(map[string]any) {
				if x, ok := obj[name]; ok {
					errs = append(errs, s.validate(file, sub.(map[string]any), x, at+"/"+name)...)
				}
			}
		case "additionalProperties":
			props, _ := schema["properties"].(map[string]any)
			for name, x := range obj {
				if _, ok := props[name]; ok {
					continue
				}
				switch a := want.(type) {
				case bool:
					if !a {
						fail("property %q is not allowed", name)
					}
				case map[string]any:
					errs = append(errs, s.validate(file, a, x, at+"/"+name)...)
				}
			}
		case "items":
			sub, ok := want.(map[string]any)
			if !ok {
				fail("validator: items must be a schema")
				continue
			}
			for i, x := range arr {
				errs = append(errs, s.validate(file, sub, x, fmt.Sprintf("%s/%d", at, i))...)
			}
		case "additionalItems":
			// Only meaningful with a list of item schemas, rejected above.
		case "minItems":
			if isArr && len(arr) < int(want.(float64)) {
				fail("too few items")
			}
		case "uniqueItems":
			if want == true {
				for i := range arr {
					for j := i + 1; j < len(arr); j++ {
						if reflect.DeepEqual(arr[i], arr[j]) {
							fail("items %d and %d are equal", i, j)
						}
					}
				}
			}
		case "minimum":
			if isNum && num < want.(float64) {
				fail("below minimum")
			}
		case "maximum":
			if isNum && num > want.(float64) {
				fail("above maximum")
			}
		case "minLength":
			if isStr && len([]rune(str)) < int(want.(float64)) {
				fail("too short")
			}
		case "maxLength":
			if isStr && len([]rune(str)) > int(want.(float64)) {
				fail("too long")
			}
		case "pattern":
			re, err := regexp.Compile(want.(string))
			if err != nil {
				fail("validator: pattern %q: %v", want, err)
			} else if isStr && !re.MatchString(str) {
				fail("%q does not match %q", str, want)
			}
		case "allOf":
			for _, sub := range want.([]any) {
				errs = append(errs, s.validate(file, sub.(map[string]any), v, at)...)
			}
		case "anyOf", "oneOf":
			n := 0
			var all []string
			for _, sub := range want.([]any) {
				e := s.validate(file, sub.(map[string]any), v, at)
				if len(e) == 0 {
					n++
				}
				all = append(all, e...)
			}
			if n == 0 || (k == "oneOf" && n > 1) {
				fail("%s: %d alternatives match; %v", k, n, all)
			}
		case "if", "then", "else":
			if k != "if" {
				continue
			}
			branch := "then"
			if len(s.validate(file, want.(map[string]any), v, at)) > 0 {
				branch = "else"
			}
			if sub, ok := schema[branch].(map[string]any); ok {
				errs = append(errs, s.validate(file, sub, v, at)...)
			}
		case "not":
			if len(s.validate(file, want.(map[string]any), v, at)) == 0 {
				fail("matches a forbidden schema")
			}
		default:
			if !slices.Contains(exportAnnotations, k) {
				fail("validator: keyword %q is not implemented", k)
			}
		}
	}
	return errs
}

func (s *exportSchemas) check(t *testing.T, root string, document []byte) {
	t.Helper()
	var v any
	if err := json.Unmarshal(document, &v); err != nil {
		t.Fatalf("output is not JSON: %v", err)
	}
	errs := s.validate(root, s.files[root], v, "")
	if len(errs) > 12 {
		errs = errs[:12]
	}
	for _, e := range errs {
		t.Error(e)
	}
}
