package knowledge

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"encrypinv/internal/core/lang"
)

// Languages is the binding vocabulary derived from source language rows.
var Languages = bindingLanguages()

func bindingLanguages() map[string]bool {
	out := make(map[string]bool)
	for _, id := range lang.IDs() {
		if lang.Kind(id) == lang.KindSource || lang.Get(id).Binding {
			out[id] = true
		}
	}
	return out
}

// ParseFormats says how to read an argument into an entity.
//
//	name            the argument is an algorithm name: resolve it as a whole name
//	transformation  JCA style ALG/MODE/PADDING (or a bare ALG): split on "/" and
//	                resolve each part; a bare ALG is flagged as a default
//	oid             a dotted object identifier
//	jose-alg        a JOSE "alg" value
//	cipher-suite    a TLS cipher-suite name
//	ssh-name        an SSH algorithm name
//	protocol        a protocol or version constant (TLS 1.0, SSLv3)
//	curve           an elliptic-curve name
var ParseFormats = map[string]bool{
	"name": true, "transformation": true, "oid": true, "jose-alg": true,
	"cipher-suite": true, "ssh-name": true, "protocol": true, "curve": true,
	"cng-id": true, "openssl-id": true, "erlang-atom": true,
}

// ParamKinds says what a parameter argument means.
var ParamKinds = map[string]bool{
	"key-bits": true, "key-bytes": true, "iterations": true, "mode": true,
	"padding": true, "curve": true, "hash": true, "salt-bytes": true,
	"nonce-bytes": true, "tag-bits": true, "protocol-version": true,
	"cost": true, "memory-kib": true, "parallelism": true, "output-bytes": true,
}

// ArgRef points at a call argument and says how to read it. Name is optional:
// when set, a keyword argument with that name is used first (Python
// key_size=2048, C# named arguments), and Arg is the positional index used when
// the call does not name it. Arg may be -1 only when Name is set (keyword-only
// parameters).
type ArgRef struct {
	Arg   int    `json:"arg"`
	Name  string `json:"name,omitempty"`
	Parse string `json:"parse"`
	// Scope restricts or prioritizes resolution within one ecosystem's
	// scoped_names (for example pgcrypto-gensalt where "bf" means bcrypt).
	Scope string `json:"scope,omitempty"`
	// Prefix is written in front of the value before it is looked up, for a
	// call that passes only the variant (keccak.new(digest_bits=256) reads
	// "Keccak-" + "256"). Only with parse "name".
	Prefix string `json:"prefix,omitempty"`
	// Default is the entity when the argument is not passed at all: the
	// library's documented default (argon2.PasswordHasher() is Argon2id).
	Default string `json:"default,omitempty"`
	// Fallback is the entity when the argument is passed but cannot be read or
	// is not a known name. It must be true whatever the value is: the family
	// (DH for an unlisted group), never one of its variants.
	Fallback string `json:"fallback,omitempty"`
	// Rest says that every positional argument from Arg onwards is one element
	// of a list (a config directive such as "ssl_ciphers A:B:C"), or when Name
	// is set, that named option's string value is split at whitespace and
	// commas into list elements. Each element is read on its own. Not with params.
	Rest bool `json:"rest,omitempty"`
	// DropPrefixes marks list elements that remove or reorder instead of
	// enabling ("!MD5" in an OpenSSL cipher string); they are not uses.
	// TrimPrefixes is list syntax stripped before the element is read ("+" in
	// sshd_config). Both only with Rest.
	DropPrefixes []string `json:"drop_prefixes,omitempty"`
	TrimPrefixes []string `json:"trim_prefixes,omitempty"`
}

// ParamRule says that argument Arg of the call is a parameter of kind As. When
// Kind is "mode", "padding", "hash" or "curve" the value is a name and Parse
// says how to resolve it (default "name").
type ParamRule struct {
	Arg int `json:"arg"`
	// Name is the keyword of the argument (see ArgRef.Name).
	Name  string `json:"name,omitempty"`
	As    string `json:"as"`
	Parse string `json:"parse,omitempty"`
	// Entity limits this parameter to one resolved primary entity. A shared
	// API may use the same argument position differently for other algorithms.
	Entity string `json:"entity,omitempty"`
}

// Snippet is a code sample that a binding must (positive) or must not
// (negative) recognise. Expect is an entity ID for a positive sample and the
// word "none" for a negative one.
type Snippet struct {
	Code   string `json:"code"`
	Expect string `json:"expect"`
}

// BindingTests carries the positive and negative sample every binding ships.
type BindingTests struct {
	Positive []Snippet `json:"positive"`
	Negative []Snippet `json:"negative"`
}

// Binding maps one library API symbol to an entity (or to an argument that
// names one), with rules for reading its parameters and the role of the call.
// Binding data for a language arrives with the reader for that language.
// Stated is what a binding's symbol states about the use by its name.
type Stated struct {
	KeyBits int    `json:"key_bits,omitempty"`
	Mode    string `json:"mode,omitempty"`
	Hash    string `json:"hash,omitempty"`
}

type Binding struct {
	ID       string `json:"id"`
	Language string `json:"language"`
	Library  string `json:"library"`
	Symbol   string `json:"symbol"`
	// Match is "member-name" only for an algorithm-unknown operation whose
	// terminal call name alone states the action (for example validate_otp).
	// Empty means the normal, import-qualified exact-symbol lookup.
	Match string `json:"match,omitempty"`
	// AnyArgPrefix requires one written argument to begin with this exact
	// prefix. It narrows command and API effects whose operation depends on
	// a subcommand path; unresolved arguments do not satisfy the guard.
	AnyArgPrefix string `json:"any_arg_prefix,omitempty"`
	// AnyArgEquals requires a complete written argument. Use this for exact
	// command endpoints so similarly named paths do not satisfy the rule.
	AnyArgEquals string `json:"any_arg_equals,omitempty"`
	// AnyArgName requires an argument with this exact Name (e.g. a CLI option
	// paired by the shell reader).
	AnyArgName string `json:"any_arg_name,omitempty"`
	Role       string `json:"role"`
	// UnknownReason marks a security operation whose algorithm cannot be
	// determined from this API alone (for example, a negotiated connection).
	// It is exclusive with entity, entity_from and entity_candidates.
	UnknownReason string `json:"unknown_reason,omitempty"`
	// OperationKind distinguishes a control such as token verification from
	// a named primitive operation. Empty means crypto-operation.
	OperationKind string `json:"operation_kind,omitempty"`
	// AllowedFrom names a literal list of algorithms permitted by a protocol
	// API. The chosen runtime algorithm remains unknown.
	AllowedFrom *ArgRef `json:"allowed_from,omitempty"`
	// ConstructorType declares the type returned by a constructor call. A
	// receiver_type method binding may then follow a simple assignment of it.
	ConstructorType string `json:"constructor_type,omitempty"`
	// ReceiverType identifies the constructor type whose methods this binding
	// describes. The symbol must be <receiver_type>.<method>.
	ReceiverType string `json:"receiver_type,omitempty"`
	// Entity is the fixed entity the symbol stands for; EntityFrom reads the
	// entity from an argument. Exactly one is set.
	Entity     string  `json:"entity,omitempty"`
	EntityFrom *ArgRef `json:"entity_from,omitempty"`
	// ParamsOnly marks a call that names no algorithm and only refines an
	// object created earlier (KeyPairGenerator.initialize(1024) after
	// KeyPairGenerator.getInstance("RSA")): the binding has no entity, and the
	// scanner applies Params to the nearest earlier use of the same receiver
	// type in the same function. At least one param is required.
	ParamsOnly bool `json:"params_only,omitempty"`
	// EntityCandidates lists the entities a symbol may stand for when the call
	// does not decide (ec.generate_private_key makes an ECDSA or an ECDH key).
	// The scanner reports an ambiguous finding with one candidate per entity,
	// never a pick. At least two; not with entity, entity_from or params_only.
	EntityCandidates []string `json:"entity_candidates,omitempty"`
	// DefaultMode names the mode entity that applies when a transformation
	// argument is a bare algorithm (the provider default, for example ECB for
	// the Java JCE when only "AES" is given). Only with entity_from parse
	// "transformation". It is library knowledge and carries the binding's
	// sources; the scanner reports it as inferred, never as written.
	DefaultMode string `json:"default_mode,omitempty"`
	// States is what the symbol's own name says (EVP_aes_256_gcm, Aes256Gcm,
	// pbkdf2_hmac::<Sha256>), applied to the entity.
	States *Stated `json:"states,omitempty"`
	// TypeArg reads the first generic argument of the call (Hkdf::<Sha256>::new)
	// as a stated fact: "hash" or "key_bits". The symbol is written without type
	// arguments; a call that has them matches it when no binding has the symbol
	// as written. An argument the data does not name states nothing.
	TypeArg string `json:"type_arg,omitempty"`
	// Reference marks a symbol used as a value/type reference (such as
	// crypto.SHA256 or ml_kem::MlKem768) rather than a call.
	Reference bool         `json:"reference,omitempty"`
	Params    []ParamRule  `json:"params,omitempty"`
	Tests     BindingTests `json:"tests"`
	Notes     string       `json:"notes,omitempty"`
	Sources   []Source     `json:"sources"`
	ReviewBy  string       `json:"review_by"`
}

type bindingFile struct {
	SchemaVersion int       `json:"schema_version"`
	Bindings      []Binding `json:"bindings"`
}

func (kb *KB) addBindings(f bindingFile) error {
	var errs []error
	seenID := map[string]bool{}
	seenKey := map[string]string{}
	for _, b := range kb.bindings {
		seenID[b.ID] = true
		seenKey[b.Language+"|"+b.Library+"|"+b.Symbol] = b.ID
	}
	for _, b := range f.Bindings {
		who := "binding " + b.ID
		if b.ID == "" {
			errs = append(errs, fmt.Errorf("binding needs an id: %+v", b))
			continue
		}
		if seenID[b.ID] {
			errs = append(errs, fmt.Errorf("%s: duplicate id", who))
		}
		seenID[b.ID] = true
		if !Languages[b.Language] && b.Language != "*" {
			errs = append(errs, fmt.Errorf("%s: unknown language %q", who, b.Language))
		}
		if b.Match != "" && b.Match != "member-name" {
			errs = append(errs, fmt.Errorf("%s: unknown match %q", who, b.Match))
		}
		if b.Language == "*" && b.Match != "member-name" {
			errs = append(errs, fmt.Errorf("%s: language * requires member-name match", who))
		}
		if b.Match == "member-name" && (strings.ContainsAny(b.Symbol, ".:/ ") || b.UnknownReason == "" || b.OperationKind != "security-control") {
			errs = append(errs, fmt.Errorf("%s: member-name needs one bare call name, unknown_reason and security-control kind", who))
		}
		if strings.ContainsAny(b.AnyArgPrefix, "\r\n\x00") {
			errs = append(errs, fmt.Errorf("%s: any_arg_prefix contains a control character", who))
		}
		if strings.ContainsAny(b.AnyArgEquals, "\r\n\x00") {
			errs = append(errs, fmt.Errorf("%s: any_arg_equals contains a control character", who))
		}
		if strings.ContainsAny(b.AnyArgName, "\r\n\x00") {
			errs = append(errs, fmt.Errorf("%s: any_arg_name contains a control character", who))
		}
		guardCount := 0
		for _, g := range []string{b.AnyArgEquals, b.AnyArgPrefix, b.AnyArgName} {
			if g != "" {
				guardCount++
			}
		}
		if guardCount > 1 {
			errs = append(errs, fmt.Errorf("%s: use only one argument guard", who))
		}
		if b.Library == "" || b.Symbol == "" {
			errs = append(errs, fmt.Errorf("%s: needs a library and a symbol", who))
		}
		key := b.Language + "|" + b.Library + "|" + b.Symbol
		if prev, dup := seenKey[key]; dup {
			errs = append(errs, fmt.Errorf("%s: same language, library and symbol as %s", who, prev))
		}
		seenKey[key] = b.ID
		if !Roles[b.Role] {
			errs = append(errs, fmt.Errorf("%s: unknown role %q", who, b.Role))
		}
		if b.OperationKind != "" && b.OperationKind != "crypto-operation" && b.OperationKind != "security-control" {
			errs = append(errs, fmt.Errorf("%s: unknown operation_kind %q", who, b.OperationKind))
		}
		if b.AllowedFrom != nil && (b.UnknownReason == "" || b.AllowedFrom.Parse != "jose-alg") {
			errs = append(errs, fmt.Errorf("%s: allowed_from requires unknown_reason and jose-alg parse", who))
		}
		if b.ReceiverType != "" && !strings.HasPrefix(b.Symbol, b.ReceiverType+".") {
			errs = append(errs, fmt.Errorf("%s: receiver_type must prefix symbol", who))
		}
		if b.Reference {
			if b.Entity == "" {
				errs = append(errs, fmt.Errorf("%s: reference binding requires entity", who))
			}
			if b.Match != "" || b.UnknownReason != "" || b.EntityFrom != nil || len(b.EntityCandidates) > 0 ||
				b.ParamsOnly || b.TypeArg != "" || b.AllowedFrom != nil || b.DefaultMode != "" ||
				b.AnyArgPrefix != "" || b.AnyArgEquals != "" || b.AnyArgName != "" || len(b.Params) > 0 || b.States != nil {
				errs = append(errs, fmt.Errorf("%s: reference binding cannot set call-only fields", who))
			}
		}
		switch {
		case b.UnknownReason != "":
			if b.Entity != "" || b.EntityFrom != nil || len(b.EntityCandidates) > 0 || b.ParamsOnly {
				errs = append(errs, fmt.Errorf("%s: unknown_reason excludes entity resolution", who))
			}
		case len(b.EntityCandidates) > 0:
			if b.Entity != "" || b.EntityFrom != nil || b.ParamsOnly {
				errs = append(errs, fmt.Errorf("%s: entity_candidates excludes entity, entity_from and params_only", who))
			}
			if len(b.EntityCandidates) < 2 {
				errs = append(errs, fmt.Errorf("%s: entity_candidates needs at least two entities", who))
			}
			seenCand := map[string]bool{}
			for _, c := range b.EntityCandidates {
				if _, ok := kb.entities[c]; !ok {
					errs = append(errs, fmt.Errorf("%s: unknown candidate entity %q", who, c))
				}
				if seenCand[c] {
					errs = append(errs, fmt.Errorf("%s: candidate %q listed twice", who, c))
				}
				seenCand[c] = true
			}
		case b.Entity != "" && b.EntityFrom != nil:
			errs = append(errs, fmt.Errorf("%s: set entity or entity_from, not both", who))
		case b.ParamsOnly && (b.Entity != "" || b.EntityFrom != nil):
			errs = append(errs, fmt.Errorf("%s: params_only means no entity and no entity_from", who))
		case b.ParamsOnly:
			if len(b.Params) == 0 {
				errs = append(errs, fmt.Errorf("%s: params_only needs at least one param", who))
			}
		case b.Entity == "" && b.EntityFrom == nil:
			errs = append(errs, fmt.Errorf("%s: needs entity, entity_from, entity_candidates or params_only", who))
		case b.Entity != "":
			if _, ok := kb.entities[b.Entity]; !ok {
				errs = append(errs, fmt.Errorf("%s: unknown entity %q", who, b.Entity))
			}
		default:
			if b.EntityFrom.Arg < 0 && b.EntityFrom.Name == "" {
				errs = append(errs, fmt.Errorf("%s: entity_from.arg must not be negative (unless a keyword name is given)", who))
			}
			if !b.EntityFrom.Rest && len(b.EntityFrom.DropPrefixes)+len(b.EntityFrom.TrimPrefixes) > 0 {
				errs = append(errs, fmt.Errorf("%s: drop_prefixes and trim_prefixes need rest", who))
			}
			if b.EntityFrom.Rest && (len(b.Params) > 0 || (b.EntityFrom.Arg < 0 && b.EntityFrom.Name == "")) {
				errs = append(errs, fmt.Errorf("%s: rest needs a position or name and takes no params", who))
			}
			if b.EntityFrom.Prefix != "" && b.EntityFrom.Parse != "name" && b.EntityFrom.Parse != "protocol" {
				errs = append(errs, fmt.Errorf("%s: entity_from.prefix needs parse name or protocol", who))
			}
			for _, id := range []string{b.EntityFrom.Default, b.EntityFrom.Fallback} {
				if _, ok := kb.entities[id]; id != "" && !ok {
					errs = append(errs, fmt.Errorf("%s: entity_from default or fallback %q is not an entity", who, id))
				}
			}
			if b.EntityFrom.Rest && b.EntityFrom.Default+b.EntityFrom.Fallback+b.EntityFrom.Prefix != "" {
				errs = append(errs, fmt.Errorf("%s: rest takes no prefix, default or fallback", who))
			}
			if b.EntityFrom.Scope != "" && !Ecosystems[b.EntityFrom.Scope] {
				errs = append(errs, fmt.Errorf("%s: entity_from.scope %q is not a known ecosystem", who, b.EntityFrom.Scope))
			}
			if !ParseFormats[b.EntityFrom.Parse] {
				errs = append(errs, fmt.Errorf("%s: unknown entity_from.parse %q", who, b.EntityFrom.Parse))
			}
		}
		if st := b.States; st != nil {
			if st.KeyBits < 0 || st.KeyBits == 0 && st.Mode == "" && st.Hash == "" {
				errs = append(errs, fmt.Errorf("%s: states is empty or has a negative key size", who))
			}
			if m, ok := kb.entities[st.Mode]; st.Mode != "" && (!ok || m.Type != "mode" && m.Type != "aead") {
				errs = append(errs, fmt.Errorf("%s: states.mode %q is not a mode entity", who, st.Mode))
			}
			if h, ok := kb.entities[st.Hash]; st.Hash != "" && (!ok || h.Type != "hash" && h.Type != "xof") {
				errs = append(errs, fmt.Errorf("%s: states.hash %q is not a hash entity", who, st.Hash))
			}
		}
		if b.TypeArg != "" && !TypeArgKinds[b.TypeArg] {
			errs = append(errs, fmt.Errorf("%s: unknown type_arg %q", who, b.TypeArg))
		}
		if b.TypeArg != "" && strings.Contains(b.Symbol, "<") {
			errs = append(errs, fmt.Errorf("%s: type_arg needs a symbol written without type arguments", who))
		}
		if b.DefaultMode != "" {
			if m, ok := kb.entities[b.DefaultMode]; !ok || m.Type != "mode" {
				errs = append(errs, fmt.Errorf("%s: default_mode %q is not a mode entity", who, b.DefaultMode))
			}
			if b.EntityFrom == nil || b.EntityFrom.Parse != "transformation" {
				errs = append(errs, fmt.Errorf("%s: default_mode only applies to entity_from with parse transformation", who))
			}
		}
		for i, p := range b.Params {
			if (p.Arg < 0 && p.Name == "") || !ParamKinds[p.As] {
				errs = append(errs, fmt.Errorf("%s: params[%d]: bad arg or kind %q", who, i, p.As))
			}
			if p.Parse != "" && !ParseFormats[p.Parse] {
				errs = append(errs, fmt.Errorf("%s: params[%d]: unknown parse %q", who, i, p.Parse))
			}
			if p.Entity != "" {
				if _, ok := kb.entities[p.Entity]; !ok {
					errs = append(errs, fmt.Errorf("%s: params[%d]: unknown entity %q", who, i, p.Entity))
				}
			}
		}
		if len(b.Tests.Positive) == 0 || len(b.Tests.Negative) == 0 {
			errs = append(errs, fmt.Errorf("%s: every binding ships at least one positive and one negative test snippet", who))
		}
		for i, s := range b.Tests.Positive {
			if s.Code == "" {
				errs = append(errs, fmt.Errorf("%s: positive[%d]: empty code", who, i))
			}
			if _, ok := kb.entities[s.Expect]; !ok && !(s.Expect == "unknown" && b.UnknownReason != "") {
				errs = append(errs, fmt.Errorf("%s: positive[%d]: expect %q is not an entity", who, i, s.Expect))
			}
		}
		for i, s := range b.Tests.Negative {
			if s.Code == "" {
				errs = append(errs, fmt.Errorf("%s: negative[%d]: empty code", who, i))
			}
			if s.Expect != "none" {
				errs = append(errs, fmt.Errorf("%s: negative[%d]: expect must be \"none\"", who, i))
			}
		}
		_, serrs := checkSources(who, b.Sources)
		errs = append(errs, serrs...)
		if _, err := parseDate(b.ReviewBy); err != nil {
			errs = append(errs, fmt.Errorf("%s: review_by must be YYYY-MM-DD: %v", who, err))
		}
		kb.bindings = append(kb.bindings, b)
	}
	return errors.Join(errs...)
}

// Bindings returns every binding sorted by ID.
func (kb *KB) Bindings() []Binding {
	out := append([]Binding(nil), kb.bindings...)
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// BindingsFor returns the bindings for a language and symbol (symbol match is
// exact, never a substring). An empty library matches every library.
func (kb *KB) BindingsFor(language, library, symbol string) []Binding {
	var out []Binding
	for _, b := range kb.Bindings() {
		if b.Language == language && b.Symbol == symbol && (library == "" || b.Library == library) {
			out = append(out, b)
		}
	}
	return out
}
