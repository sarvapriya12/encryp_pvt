package knowledge

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"strings"

	"encrypinv/data"
	"encrypinv/internal/core/readerdata"
)

type readersFile struct {
	SchemaVersion  int                 `json:"schema_version"`
	OpenSSL        *opensslData        `json:"openssl"`
	ConfigLists    *configListsData    `json:"config_lists"`
	CommandOptions *commandOptionsData `json:"command_options"`
	AssetClaims    *assetClaimData     `json:"asset_claims"`
}

type assetClaimData struct {
	Rules    map[string]string `json:"rules"`
	Details  map[string]string `json:"details"`
	Sources  []Source          `json:"sources"`
	ReviewBy string            `json:"review_by"`
}

// The embedded table remains the default for small custom knowledge sets
// that do not ship readers.json. A supplied asset_claims table may replace it.
var defaultAssetClaims = func() assetClaimData {
	b, err := fs.ReadFile(data.Knowledge(), "readers.json")
	if err != nil {
		panic(err)
	}
	var f readersFile
	if err := json.Unmarshal(b, &f); err != nil {
		panic(err)
	}
	if f.AssetClaims == nil {
		panic("embedded readers.json has no asset_claims")
	}
	return *f.AssetClaims
}()

type commandOptionsData struct {
	Commands map[string][]string `json:"commands"`
	Sources  []Source            `json:"sources"`
	ReviewBy string              `json:"review_by"`
	Verify   bool                `json:"verify,omitempty"`
}

type opensslData struct {
	Digests        []string          `json:"digests"`
	Ciphers        []string          `json:"ciphers"`
	CipherPrefixes []string          `json:"cipher_prefixes"`
	Protocols      map[string]string `json:"protocols"`
	Sources        []Source          `json:"sources"`
	ReviewBy       string            `json:"review_by"`
	Verify         bool              `json:"verify,omitempty"`
}

type configListsData struct {
	Rules    []configListRule `json:"rules"`
	Sources  []Source         `json:"sources"`
	ReviewBy string           `json:"review_by"`
	Verify   bool             `json:"verify,omitempty"`
}

type configListRule struct {
	Kind string     `json:"kind"`
	Any  [][]string `json:"any"`
}

func checkStringList(who string, items []string) []error {
	var errs []error
	if len(items) == 0 {
		return []error{fmt.Errorf("%s: must be non-empty", who)}
	}
	seen := make(map[string]bool, len(items))
	for i, s := range items {
		if strings.TrimSpace(s) == "" {
			errs = append(errs, fmt.Errorf("%s[%d]: empty entry", who, i))
			continue
		}
		if seen[s] {
			errs = append(errs, fmt.Errorf("%s: duplicate %q", who, s))
		}
		seen[s] = true
	}
	return errs
}

func (kb *KB) addReaders(f readersFile) error {
	var errs []error
	if f.AssetClaims != nil {
		who := "readers.asset_claims"
		_, serrs := checkSources(who, f.AssetClaims.Sources)
		errs = append(errs, serrs...)
		if _, err := parseDate(f.AssetClaims.ReviewBy); err != nil {
			errs = append(errs, fmt.Errorf("%s: review_by must be YYYY-MM-DD: %v", who, err))
		}
		if len(f.AssetClaims.Rules) == 0 || len(f.AssetClaims.Details) == 0 {
			errs = append(errs, fmt.Errorf("%s: rules and details must be non-empty", who))
		}
		for key := range defaultAssetClaims.Rules {
			if f.AssetClaims.Rules[key] == "" {
				errs = append(errs, fmt.Errorf("%s.rules: missing %q", who, key))
			}
		}
		for key := range defaultAssetClaims.Details {
			if f.AssetClaims.Details[key] == "" {
				errs = append(errs, fmt.Errorf("%s.details: missing %q", who, key))
			}
		}
		for key, value := range f.AssetClaims.Rules {
			if key == "" || value == "" {
				errs = append(errs, fmt.Errorf("%s.rules: empty key or value", who))
			}
		}
		for key, value := range f.AssetClaims.Details {
			if key == "" || value == "" {
				errs = append(errs, fmt.Errorf("%s.details: empty key or value", who))
			}
		}
		kb.assetClaims = *f.AssetClaims
	}
	if f.OpenSSL != nil {
		who := "readers.openssl"
		_, serrs := checkSources(who, f.OpenSSL.Sources)
		errs = append(errs, serrs...)
		if _, err := parseDate(f.OpenSSL.ReviewBy); err != nil {
			errs = append(errs, fmt.Errorf("%s: review_by must be YYYY-MM-DD: %v", who, err))
		}
		errs = append(errs, checkStringList(who+".digests", f.OpenSSL.Digests)...)
		errs = append(errs, checkStringList(who+".ciphers", f.OpenSSL.Ciphers)...)
		errs = append(errs, checkStringList(who+".cipher_prefixes", f.OpenSSL.CipherPrefixes)...)
		if len(f.OpenSSL.Protocols) == 0 {
			errs = append(errs, fmt.Errorf("%s.protocols: must be non-empty", who))
		} else {
			for k, v := range f.OpenSSL.Protocols {
				if strings.TrimSpace(k) == "" || strings.TrimSpace(v) == "" {
					errs = append(errs, fmt.Errorf("%s.protocols: empty key or value (%q: %q)", who, k, v))
				}
			}
		}
		kb.readerData.Shell = readerdata.Shell{
			Digests:        slices.Clone(f.OpenSSL.Digests),
			Ciphers:        slices.Clone(f.OpenSSL.Ciphers),
			CipherPrefixes: slices.Clone(f.OpenSSL.CipherPrefixes),
			Protocols:      maps.Clone(f.OpenSSL.Protocols),
		}
	}
	if f.ConfigLists != nil {
		who := "readers.config_lists"
		_, serrs := checkSources(who, f.ConfigLists.Sources)
		errs = append(errs, serrs...)
		if _, err := parseDate(f.ConfigLists.ReviewBy); err != nil {
			errs = append(errs, fmt.Errorf("%s: review_by must be YYYY-MM-DD: %v", who, err))
		}
		if len(f.ConfigLists.Rules) == 0 {
			errs = append(errs, fmt.Errorf("%s.rules: must be non-empty", who))
		}
		seenKinds := make(map[string]bool, len(f.ConfigLists.Rules))
		rules := make([]readerdata.ListRule, 0, len(f.ConfigLists.Rules))
		for i, r := range f.ConfigLists.Rules {
			rwho := fmt.Sprintf("%s.rules[%d]", who, i)
			if strings.TrimSpace(r.Kind) == "" {
				errs = append(errs, fmt.Errorf("%s: kind must be non-empty", rwho))
			} else if seenKinds[r.Kind] {
				errs = append(errs, fmt.Errorf("%s: duplicate kind %q", rwho, r.Kind))
			}
			seenKinds[r.Kind] = true
			if len(r.Any) == 0 {
				errs = append(errs, fmt.Errorf("%s: must have at least one clause", rwho))
			}
			any := make([][]string, 0, len(r.Any))
			for j, clause := range r.Any {
				if len(clause) == 0 {
					errs = append(errs, fmt.Errorf("%s.any[%d]: clause must be non-empty", rwho, j))
				}
				for k, word := range clause {
					if strings.TrimSpace(word) == "" {
						errs = append(errs, fmt.Errorf("%s.any[%d][%d]: empty word", rwho, j, k))
					}
				}
				any = append(any, slices.Clone(clause))
			}
			rules = append(rules, readerdata.ListRule{Kind: r.Kind, Any: any})
		}
		kb.readerData.Lists = rules
	}
	if f.CommandOptions != nil {
		who := "readers.command_options"
		_, serrs := checkSources(who, f.CommandOptions.Sources)
		errs = append(errs, serrs...)
		if _, err := parseDate(f.CommandOptions.ReviewBy); err != nil {
			errs = append(errs, fmt.Errorf("%s: review_by must be YYYY-MM-DD: %v", who, err))
		}
		if len(f.CommandOptions.Commands) == 0 {
			errs = append(errs, fmt.Errorf("%s.commands: must be non-empty", who))
		}
		cmdOpts := make(map[string]map[string]bool, len(f.CommandOptions.Commands))
		for cmd, opts := range f.CommandOptions.Commands {
			if strings.TrimSpace(cmd) == "" {
				errs = append(errs, fmt.Errorf("%s.commands: empty command name", who))
				continue
			}
			errs = append(errs, checkStringList(who+".commands."+cmd, opts)...)
			m := make(map[string]bool, len(opts))
			for _, o := range opts {
				m[o] = true
			}
			cmdOpts[cmd] = m
		}
		kb.readerData.Shell.CommandOptions = cmdOpts
	}
	return errors.Join(errs...)
}

// AssetRule and AssetDetail give the scanner the reviewed vocabulary of
// decoded keys, keystores, and construction claims.
func (kb *KB) AssetRule(key string) string {
	if kb.assetClaims.Rules != nil {
		return kb.assetClaims.Rules[key]
	}
	return defaultAssetClaims.Rules[key]
}
func (kb *KB) AssetDetail(key string) string {
	if kb.assetClaims.Details != nil {
		return kb.assetClaims.Details[key]
	}
	return defaultAssetClaims.Details[key]
}

// ReaderData returns a copy of the knowledge-sourced reader tables and rules.
func (kb *KB) ReaderData() readerdata.Data {
	lists := make([]readerdata.ListRule, len(kb.readerData.Lists))
	for i, r := range kb.readerData.Lists {
		any := make([][]string, len(r.Any))
		for j, c := range r.Any {
			any[j] = slices.Clone(c)
		}
		lists[i] = readerdata.ListRule{Kind: r.Kind, Any: any}
	}
	refs := make(map[string]map[string]string)
	for _, b := range kb.bindings {
		if !b.Reference {
			continue
		}
		if refs[b.Language] == nil {
			refs[b.Language] = make(map[string]string)
		}
		refs[b.Language][b.Symbol] = b.Library
	}
	var cmdOpts map[string]map[string]bool
	if len(kb.readerData.Shell.CommandOptions) > 0 {
		cmdOpts = make(map[string]map[string]bool, len(kb.readerData.Shell.CommandOptions))
		for cmd, opts := range kb.readerData.Shell.CommandOptions {
			cmdOpts[cmd] = maps.Clone(opts)
		}
	}
	return readerdata.Data{
		Shell: readerdata.Shell{
			Digests:        slices.Clone(kb.readerData.Shell.Digests),
			Ciphers:        slices.Clone(kb.readerData.Shell.Ciphers),
			CipherPrefixes: slices.Clone(kb.readerData.Shell.CipherPrefixes),
			Protocols:      maps.Clone(kb.readerData.Shell.Protocols),
			CommandOptions: cmdOpts,
		},
		Lists:      lists,
		References: refs,
	}
}
