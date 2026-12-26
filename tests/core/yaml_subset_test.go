package core_test

import (
	"context"
	"encoding/json"
	"os"
	"reflect"
	"sort"
	"testing"

	"encrypinv/internal/core/lines"
	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/readers/config"
	"encrypinv/internal/core/resolve"
)

// These are the 35 P3 probe inputs. Expected strings are PyYAML's flattened
// values for the supported subset; unsupported syntax has no scalar output.
func TestYAMLSubsetProbeCases(t *testing.T) {
	var cases []struct {
		Name string `json:"name"`
		YAML string `json:"yaml"`
	}
	data, err := os.ReadFile("testdata/yaml_cases.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	expected := map[string][]string{
		"simple_kv":        {"algo=AES"},
		"nested_2space":    {"crypto.cipher=AES-256-GCM", "crypto.hash=SHA-256"},
		"nested_4space":    {"crypto.cipher=AES", "crypto.sub.mode=GCM"},
		"anchor_and_alias": {"defaults.cipher=AES"}, "scalar_anchor_alias": {},
		"block_scalar_literal": {"next=ok"}, "block_scalar_folded": {"next=ok"},
		"quoted_key_colon_nospace": {"a:b=val1"},
		"quoted_key_colon_space":   {"c: d=val2"},
		"single_quoted_key_colon":  {"e:f=val3"},
		"quoted_key_with_space":    {"my key=val4"},
		"flow_map":                 {}, "flow_list": {},
		"comment_full_and_inline": {"key=value"},
		"comment_hash_in_quotes":  {"key=abc # not comment"},
		"comment_hash_nospace":    {"key=foo#bar"},
		"multi_document":          {"sec.a=1", "other=2"},
		"multi_doc_explicit_end":  {"a=1", "b=2"},
		"duplicate_keys":          {"cipher=ChaCha20"},
		"crlf_newlines":           {"app.algo=RSA", "app.bits=2048"},
		"tab_indent":              {}, "tab_after_colon": {},
		"nested_list_of_maps":             {"keys[0].name=k1", "keys[0].alg=RSA", "keys[1].name=k2", "keys[1].alg=ECDSA"},
		"keys_with_dots":                  {"spring.crypto.algo=AES", "app.db.cipher=GCM"},
		"empty_value_followed_by_sibling": {"empty_key=", "next_key=val"},
		"empty_value_followed_by_nested":  {"parent.child=val", "sibling=s"},
		"explicit_null_and_tilde":         {"a=", "b="},
		"value_with_colon_space_quoted":   {"msg=a: b"},
		"value_with_colon_space_plain":    {},
		"value_url_with_port":             {"endpoint=https://example.com:8443/api"},
		"value_with_equals":               {"params=mode=gcm"},
		"quoted_empty_value":              {"empty=", "next=ok"},
		"env_list_in_yaml":                {},
		"interpolation_var":               {},
		"boolean_and_number":              {"enabled=true", "port=443"},
	}
	skipped := map[string]int{
		"anchor_and_alias": 2, "scalar_anchor_alias": 2,
		"block_scalar_literal": 3, "block_scalar_folded": 3,
		"flow_map": 1, "flow_list": 1, "tab_indent": 1,
		"tab_after_colon":              1,
		"value_with_colon_space_plain": 1, "interpolation_var": 1,
	}
	if len(cases) != 35 {
		t.Fatalf("probe case count = %d", len(cases))
	}
	for _, tc := range cases {
		t.Run(tc.Name, func(t *testing.T) {
			want, ok := expected[tc.Name]
			if !ok {
				t.Fatalf("no expectation for %s", tc.Name)
			}
			parsed := lines.ReadYAML(tc.YAML)
			var got []string
			for _, e := range parsed.Entries {
				got = append(got, e.Key+"="+e.Value)
			}
			if !reflect.DeepEqual(nonnil(got), nonnil(want)) {
				t.Errorf("shared entries = %v, want %v", got, want)
			}
			if parsed.Skipped != skipped[tc.Name] {
				t.Errorf("skipped = %d, want %d", parsed.Skipped, skipped[tc.Name])
			}
			f := observe.File{Path: "probe.yml", Lang: "yaml", Content: []byte(tc.YAML)}
			obs, err := (config.Reader{}).Read(context.Background(), f)
			if err != nil {
				t.Fatal(err)
			}
			got = nil
			for _, o := range obs {
				if o.Kind == observe.KindConfigKey {
					got = append(got, o.Symbol+"="+o.Value)
				}
			}
			// A value the parser cannot represent is still passed on as written,
			// so a binding on that key reports unknown instead of dropping it.
			wantReader := append([]string(nil), want...)
			for _, e := range parsed.Unresolved {
				wantReader = append(wantReader, e.Key+"="+e.Value)
			}
			sort.Strings(got)
			sort.Strings(wantReader)
			if !reflect.DeepEqual(nonnil(got), nonnil(wantReader)) {
				t.Errorf("reader entries = %v, want %v", got, wantReader)
			}
			ix := resolve.NewConfigIndex([]resolve.ConfigFile{{Path: "probe.yml", Content: []byte(tc.YAML)}})
			got = nil
			for _, e := range ix.Entries() {
				got = append(got, e.Key+"="+e.Value)
			}
			if tc.Name == "env_list_in_yaml" {
				if !reflect.DeepEqual(got, []string{"environment.CIPHER=AES", "environment.HASH=SHA256"}) {
					t.Errorf("compose entries = %v", got)
				}
			} else if !reflect.DeepEqual(nonnil(got), nonnil(want)) {
				t.Errorf("resolve entries = %v, want %v", got, want)
			}
		})
	}
}

func nonnil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func TestYAMLRootEnvironmentItem(t *testing.T) {
	ix := resolve.NewConfigIndex([]resolve.ConfigFile{{Path: "compose.yml", Content: []byte("- CIPHER=AES\n")}})
	entries := ix.Entries()
	if len(entries) != 1 || entries[0].Key != "CIPHER" || entries[0].Value != "AES" {
		t.Errorf("root environment item = %+v", entries)
	}
}

func TestYAMLListInsideMappingSequence(t *testing.T) {
	src := "- name: example\n  vars:\n    ssh_host_key_algorithms:\n      - ssh-ed25519\n      - rsa-sha2-512\n"
	f := observe.File{Path: "converge.yml", Lang: "yaml", Content: []byte(src)}
	obs, err := (config.Reader{}).WithData(testReaderData(t)).Read(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, o := range obs {
		if o.Kind == observe.KindCall && len(o.Args) == 1 && o.Line >= 4 {
			got = append(got, o.Args[0].Value)
		}
	}
	if !reflect.DeepEqual(got, []string{"ssh-ed25519", "rsa-sha2-512"}) {
		t.Errorf("sequence list calls = %v", got)
	}
}

func TestYAMLSubsetKeepsWhatItCannotRepresent(t *testing.T) {
	t.Parallel()
	read := func(text string) (lines.Result, []string) {
		parsed := lines.ReadYAML(text)
		f := observe.File{Path: "probe.yml", Lang: "yaml", Content: []byte(text)}
		obs, err := (config.Reader{}).Read(context.Background(), f)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, o := range obs {
			if o.Kind == observe.KindConfigKey {
				got = append(got, o.Symbol+"="+o.Value)
			}
		}
		return parsed, got
	}
	// A byte-order mark must not become part of the first key.
	if _, got := read("\ufeffssl_protocols: TLSv1\n"); !reflect.DeepEqual(got, []string{"ssl_protocols=TLSv1"}) {
		t.Errorf("BOM: reader entries = %v", got)
	}
	// An anchor alone on a section header names the section; the children are
	// ordinary keys.
	if _, got := read("b: &base\n  ssl_protocols: TLSv1\n"); !reflect.DeepEqual(got, []string{"b.ssl_protocols=TLSv1"}) {
		t.Errorf("section anchor: reader entries = %v", got)
	}
	// A flow list is not represented, but the key and its text are kept as
	// unresolved so a binding on the key does not lose it.
	parsed, got := read("ssl_protocols: [TLSv1, TLSv1.2]\n")
	if len(parsed.Entries) != 0 || len(parsed.Unresolved) != 1 || parsed.Skipped != 1 {
		t.Errorf("flow list: parsed = %+v", parsed)
	}
	if !reflect.DeepEqual(got, []string{"ssl_protocols=[TLSv1, TLSv1.2]"}) {
		t.Errorf("flow list: reader entries = %v", got)
	}
}
