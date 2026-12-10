package score

import "encrypinv/internal/core/knowledge"

// FamilyResolver maps an algorithm name to a family key. Two names are the
// same algorithm family exactly when their keys are equal. The empty key means
// "no name". The scorer never compares raw strings itself, so tests inject a
// resolver and do not depend on the knowledge-base seed data.
type FamilyResolver interface {
	Family(name string) string
}

// FuncResolver adapts a function to FamilyResolver.
type FuncResolver func(name string) string

// Family implements FamilyResolver.
func (f FuncResolver) Family(name string) string { return f(name) }

// NameResolver compares whole names after knowledge.Normalize (case folded,
// "_" and space become "-", nothing else removed). It knows no aliases, so
// "SHA256" and "SHA-256" differ. It is the fallback and the test default.
type NameResolver struct{}

// Family implements FamilyResolver.
func (NameResolver) Family(name string) string {
	if name == "" {
		return ""
	}
	return "name:" + knowledge.Normalize(name)
}

// KBResolver is the default resolver: a name that resolves in the knowledge
// base maps to its canonical entity id (so "SHA-256" and "SHA2-256" agree);
// a name that does not resolve falls back to the whole normalised name. It
// uses only whole-name resolution, so SHA-512/256 never equals SHA-256, and
// it does not climb to parent entities, so AES-128 is not the same family key
// as AES unless the data says so as an alias.
type KBResolver struct{ KB *knowledge.KB }

// Family implements FamilyResolver.
func (r KBResolver) Family(name string) string {
	if name == "" {
		return ""
	}
	if r.KB != nil {
		if e, ok := r.KB.Resolve(name); ok {
			return "id:" + e.ID
		}
		// the one scoped name labels use: JOSE's "none"
		if knowledge.Normalize(name) == "none" {
			if e, ok := r.KB.ResolveIn("jose", name); ok {
				return "id:" + e.ID
			}
		}
	}
	return NameResolver{}.Family(name)
}
