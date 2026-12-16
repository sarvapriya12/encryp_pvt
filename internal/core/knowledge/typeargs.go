package knowledge

import "strings"

// TypeArgKinds is the closed set of facts a binding may read from the first
// generic (type) argument of a call: a hash entity, or a name that states a
// key size.
var TypeArgKinds = map[string]bool{"hash": true, "key_bits": true}

// StripTypeArgs removes every balanced <...> group from a symbol, so
// "hkdf::Hkdf::<sha2::Sha256>::new" becomes "hkdf::Hkdf::new". A symbol with no
// group, or with an unbalanced one, comes back unchanged. The "::" that led
// into a removed group goes with it.
func StripTypeArgs(sym string) string {
	if !strings.Contains(sym, "<") {
		return sym
	}
	var b strings.Builder
	depth := 0
	for i := 0; i < len(sym); i++ {
		switch c := sym[i]; {
		case c == '<':
			depth++
			if depth == 1 {
				s := b.String()
				b.Reset()
				b.WriteString(strings.TrimSuffix(s, "::"))
			}
		case c == '>':
			if depth == 0 {
				return sym
			}
			depth--
		case depth == 0:
			b.WriteByte(c)
		}
	}
	if depth != 0 {
		return sym
	}
	return b.String()
}

// FirstTypeArg returns the name of the first type argument of a symbol, with
// any path in front of it dropped: "Hkdf::<sha2::Sha256>::new" gives "Sha256".
// It is empty when there is no argument or the argument is not a plain name.
func FirstTypeArg(sym string) string {
	i := strings.Index(sym, "<")
	if i < 0 {
		return ""
	}
	depth := 0
	for j := i; j < len(sym); j++ {
		switch sym[j] {
		case '<':
			depth++
		case '>':
			depth--
			if depth == 0 {
				return plainName(sym[i+1 : j])
			}
		case ',':
			if depth == 1 {
				return plainName(sym[i+1 : j])
			}
		}
	}
	return ""
}

func plainName(s string) string {
	s = strings.TrimSpace(s)
	if k := strings.LastIndex(s, "::"); k >= 0 {
		s = s[k+2:]
	}
	if s == "" || strings.ContainsAny(s, "<>&*()[] ,") {
		return ""
	}
	return s
}

// TypeArgFact says what a type argument named name states under a binding's
// type_arg kind: for "hash" the hash entity it names, for "key_bits" the key
// size it fixes. A name the knowledge base does not know states nothing (zero
// values), which keeps a generic parameter such as Digest honest.
func (kb *KB) TypeArgFact(kind, name string) (hash Entity, keyBits int) {
	if name == "" {
		return Entity{}, 0
	}
	e, ok := kb.Resolve(name)
	switch kind {
	case "hash":
		if ok && (e.Type == "hash" || e.Type == "xof") {
			return e, 0
		}
	case "key_bits":
		if n := kb.NameKeyBits(name); n > 0 {
			return Entity{}, n
		}
		if ok && len(e.KeyBits) == 1 {
			return Entity{}, e.KeyBits[0] // an entity that fixes one size (AES-256)
		}
	}
	return Entity{}, 0
}
