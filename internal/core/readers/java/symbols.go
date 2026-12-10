package java

import "strings"

// imports is the import table of one file. Resolution uses only what the file
// states: single-type imports and single static imports qualify a name;
// wildcard imports are kept but cannot qualify anything (the package of a
// wildcard-imported name is unknown), so the name stays as written and the
// import observations of the same file carry the candidate prefixes.
type imports struct {
	single       map[string]string // simple type name -> qualified name
	wildcard     []string          // package or type prefixes of "import p.*;"
	staticSingle map[string]string // member name -> qualified "p.Type.member"
	staticWild   []string          // "p.Type" of "import static p.Type.*;"
}

func newImports() *imports {
	return &imports{single: map[string]string{}, staticSingle: map[string]string{}}
}

// add records an import. path is the dotted name without a trailing ".*".
func (im *imports) add(path string, static, wildcard bool) {
	switch {
	case static && wildcard:
		im.staticWild = append(im.staticWild, path)
	case static:
		if i := strings.LastIndexByte(path, '.'); i >= 0 {
			im.staticSingle[path[i+1:]] = path
		}
	case wildcard:
		im.wildcard = append(im.wildcard, path)
	default:
		if i := strings.LastIndexByte(path, '.'); i >= 0 {
			im.single[path[i+1:]] = path
		} else {
			im.single[path] = path
		}
	}
}

// qualify returns the qualified form of a type name written in the file, or
// the name unchanged when the imports do not say. A dotted name is qualified
// through its first segment (Map.Entry with import java.util.Map).
func (im *imports) qualify(name string) string {
	if im == nil || name == "" {
		return name
	}
	first, rest := name, ""
	if i := strings.IndexByte(name, '.'); i >= 0 {
		first, rest = name[:i], name[i:]
	}
	if q, ok := im.single[first]; ok {
		return q + rest
	}
	return name
}

// typeBase reduces a type as written ("List<String>", "Foo.Bar<T>[]") to the
// name used for receiver resolution. Arrays, primitives, "var" and empty
// results yield "".
func typeBase(t string) string {
	t = strings.Join(strings.Fields(t), "")
	if t == "" || strings.Contains(t, "[") {
		return ""
	}
	depth := 0
	var b strings.Builder
	for i := 0; i < len(t); i++ {
		switch c := t[i]; {
		case c == '<':
			depth++
		case c == '>':
			if depth > 0 {
				depth--
			}
		case depth == 0:
			b.WriteByte(c)
		}
	}
	s := b.String()
	// annotations or modifiers glued in by Fields are not valid names
	if strings.ContainsAny(s, "@?&,()") {
		return ""
	}
	switch s {
	case "var", "int", "long", "short", "byte", "char", "boolean", "float", "double", "void":
		return ""
	}
	return s
}

// symbolFor builds the symbol of a call from a name chain written as
// receiver parts plus the method name. recvType, when not empty, is the
// declared type of the first part (a variable); static imports qualify bare
// method names.
func (im *imports) symbolFor(parts []string, method, recvType string) string {
	if recvType != "" {
		return im.qualify(recvType) + "." + strings.Join(append(append([]string{}, parts[1:]...), method), ".")
	}
	if len(parts) == 0 {
		if q, ok := im.staticSingle[method]; ok {
			return q
		}
		return method
	}
	chain := strings.Join(parts, ".")
	return im.qualify(chain) + "." + method
}
