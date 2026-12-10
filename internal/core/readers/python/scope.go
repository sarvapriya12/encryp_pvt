package python

// scope.go: name binding per scope (module, class, function), import and alias
// resolution, and the same-file constant table.

type scopeKind uint8

const (
	scModule scopeKind = iota
	scClass
	scFunc
)

type constEntry struct {
	val  fval
	ok   bool
	line int
	deps []string
}

type scope struct {
	kind     scopeKind
	parent   *scope
	name     string // function or class name
	fn       string // innermost enclosing named function, "" at module level
	qual     string // class qualifier for constant names ("Outer.Inner")
	imports  map[string]map[string]bool
	assigned map[string]int
	alias    map[string]*expr
	consts   map[string]*constEntry
}

func newScope(kind scopeKind, parent *scope, name string) *scope {
	sc := &scope{kind: kind, parent: parent, name: name,
		imports: map[string]map[string]bool{}, assigned: map[string]int{},
		alias: map[string]*expr{}, consts: map[string]*constEntry{}}
	if parent != nil {
		sc.fn = parent.fn
		sc.qual = parent.qual
	}
	switch kind {
	case scFunc:
		sc.fn = name
	case scClass:
		if sc.qual == "" {
			sc.qual = name
		} else {
			sc.qual += "." + name
		}
	}
	return sc
}

func (sc *scope) bindImport(name, target string) {
	if sc.imports[name] == nil {
		sc.imports[name] = map[string]bool{}
	}
	sc.imports[name][target] = true
}

// isConstName reports whether name is an UPPER_CASE constant name: at least one
// capital letter and no lowercase letters (leading underscores allowed).
func isConstName(name string) bool {
	upper := false
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'A' && c <= 'Z':
			upper = true
		case c >= '0' && c <= '9', c == '_':
		default:
			return false
		}
	}
	return upper
}

// bindTarget records the names bound by an assignment target.
func (sc *scope) bindTarget(e *expr) {
	if e == nil {
		return
	}
	switch e.kind {
	case eName:
		sc.assigned[e.s]++
	case eSeq:
		for _, k := range e.kids {
			sc.bindTarget(k)
		}
	}
}

// chain reports whether e is a plain dotted name such as a.b.c.
func isChain(e *expr) bool {
	for e != nil {
		switch e.kind {
		case eName:
			return true
		case eAttr:
			e = e.a
		default:
			return false
		}
	}
	return false
}

// collect records the bindings of a statement list (not entering def or class bodies).
func (sc *scope) collect(list []*stmt) {
	for _, st := range list {
		switch st.kind {
		case stImport:
			for _, sp := range st.imports {
				if sp.star || sp.bind == "" {
					continue
				}
				target := sp.path
				if !sp.from && sp.alias == "" {
					target = sp.bind
				}
				sc.bindImport(sp.bind, target)
			}
		case stAssign:
			for _, t := range st.targets {
				sc.bindTarget(t)
			}
			if sc.kind == scModule && len(st.targets) == 1 && st.targets[0].kind == eName && st.value != nil && isChain(st.value) {
				sc.alias[st.targets[0].s] = st.value
			}
		case stAug:
			for _, t := range st.targets {
				sc.bindTarget(t)
			}
		case stDef, stClass:
			sc.assigned[st.name]++
		case stCompound:
			for _, t := range st.targets {
				sc.bindTarget(t)
			}
			sc.collect(st.body)
		case stBlock:
			sc.collect(st.body)
		}
	}
}

const maxAliasDepth = 8

// lookupName resolves a bare name through imports and simple aliases. ok is
// false when the name is unbound, shadowed or ambiguous; the caller then keeps
// the name as written.
func (w *walker) lookupName(name string, sc *scope, guard int) (string, bool) {
	first := true
	for s := sc; s != nil; s = s.parent {
		if s.kind == scClass && !first {
			continue
		}
		first = false
		ts, asg := s.imports[name], s.assigned[name]
		if len(ts) == 0 && asg == 0 {
			continue
		}
		if len(ts) == 1 && asg == 0 {
			for t := range ts {
				return t, true
			}
		}
		if len(ts) == 0 && asg == 1 && s.kind == scModule && guard < maxAliasDepth {
			if a := s.alias[name]; a != nil {
				if r, ok := w.render(a, s, guard+1); ok {
					return r, true
				}
			}
		}
		return name, false
	}
	return name, false
}

// render writes a callee or chain with import and alias resolution of its head.
// Calls in the chain are written as "()" and subscripts as "[]"; a head that is
// not a name is written as "?". ok reports whether the head resolved through an import.
func (w *walker) render(e *expr, sc *scope, guard int) (string, bool) {
	switch e.kind {
	case eName:
		return w.lookupName(e.s, sc, guard)
	case eAttr:
		b, ok := w.render(e.a, sc, guard)
		return b + "." + e.s, ok
	case eCall:
		b, ok := w.render(e.a, sc, guard)
		return b + "()", ok
	case eSubscript:
		b, ok := w.render(e.a, sc, guard)
		return b + "[]", ok
	}
	return "?", false
}

// constFor finds the same-file constant that e names: a module-level UPPER name
// or a class-level one reached as self.X, cls.X or Class.X.
func (w *walker) constFor(e *expr, sc *scope) (*constEntry, string) {
	switch e.kind {
	case eName:
		first := true
		for s := sc; s != nil; s = s.parent {
			if s.kind == scClass && !first {
				continue
			}
			first = false
			if len(s.imports[e.s]) == 0 && s.assigned[e.s] == 0 {
				continue
			}
			if ce := s.consts[e.s]; ce != nil && s.assigned[e.s] == 1 && len(s.imports[e.s]) == 0 {
				return ce, qualified(s, e.s)
			}
			return nil, ""
		}
	case eAttr:
		if e.a.kind != eName || !isConstName(e.s) {
			return nil, ""
		}
		var cls *scope
		switch e.a.s {
		case "self", "cls":
			for s := sc; s != nil; s = s.parent {
				if s.kind == scClass {
					cls = s
					break
				}
			}
		default:
			cls = w.classes[e.a.s]
		}
		if cls == nil {
			return nil, ""
		}
		if ce := cls.consts[e.s]; ce != nil && cls.assigned[e.s] == 1 {
			return ce, qualified(cls, e.s)
		}
	}
	return nil, ""
}

func qualified(s *scope, name string) string {
	if s.kind == scClass && s.qual != "" {
		return s.qual + "." + name
	}
	return name
}

// prepare binds names, builds child scopes and fills the constant tables, in
// source order, for one scope.
func (w *walker) prepare(list []*stmt, sc *scope) {
	sc.collect(list)
	if sc.kind != scFunc {
		w.constants(list, sc)
	}
	w.children(list, sc)
}

func (w *walker) children(list []*stmt, sc *scope) {
	for _, st := range list {
		w.tick()
		switch st.kind {
		case stDef:
			child := newScope(scFunc, sc, st.name)
			for _, p := range st.params {
				child.assigned[p]++
			}
			st.sc = child
			w.prepare(st.body, child)
		case stClass:
			child := newScope(scClass, sc, st.name)
			st.sc = child
			if _, dup := w.classes[st.name]; dup {
				w.classes[st.name] = nil
			} else {
				w.classes[st.name] = child
			}
			w.prepare(st.body, child)
		case stCompound, stBlock:
			w.children(st.body, sc)
		}
	}
}

// constants fills sc.consts from the UPPER_CASE assignments of a statement list.
func (w *walker) constants(list []*stmt, sc *scope) {
	for _, st := range list {
		switch st.kind {
		case stAssign:
			if st.value == nil {
				continue
			}
			for _, t := range st.targets {
				if t.kind != eName || !isConstName(t.s) {
					continue
				}
				line, _ := w.li.Position(st.start)
				ce := &constEntry{line: line}
				var rec foldRec
				if v, ok := w.fold(st.value, sc, &rec); ok {
					ce.val, ce.ok, ce.deps = v, true, rec.consts
				}
				sc.consts[t.s] = ce
			}
		case stCompound, stBlock:
			w.constants(st.body, sc)
		}
	}
}

func (w *walker) tick() {
	w.ticks++
	if w.ticks&0xfff == 0 && w.ctx != nil {
		if err := w.ctx.Err(); err != nil {
			panic(err)
		}
	}
}
