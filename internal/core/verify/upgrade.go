package verify

import (
	"strings"

	"encrypinv/internal/core/finding"
)

// EvidenceVerified is the evidence level this package may set.
const EvidenceVerified = "verified"

// Applied records one upgraded finding.
type Applied struct {
	Index    int // position in the slice passed to Upgrade
	File     string
	Function string
	Verified Verified
}

// Skipped records a finding that was not upgraded although evidence existed
// for its function, so a report can say why (most often: the source changed).
type Skipped struct {
	Index    int
	File     string
	Function string
	Reason   string
	// Stale is true when the reason is that the source differs from what the
	// proof covered.
	Stale bool
}

// Report is the outcome of Upgrade.
type Report struct {
	Upgraded []Applied
	// Skipped lists findings with evidence for the same function that did not
	// match (changed source, other algorithm, other file).
	Skipped []Skipped
	// NoEvidence counts findings for which no evidence names their function.
	NoEvidence int
	// ReadErrors lists findings whose file could not be read; they are left
	// untouched.
	ReadErrors []Skipped
	// UnbackedVerified lists findings that arrived already at "verified"
	// without matching evidence. Upgrade never trusts or changes them; the
	// caller decides (the scan wiring should treat them as a bug).
	UnbackedVerified []int
}

// Annotation is the one-line text recorded in Finding.Detail for a verified
// finding. The scope is the last field and is copied verbatim, so the text
// after "scope=" is exactly the evidence file's verified_claim.
func Annotation(v Verified) string {
	var b strings.Builder
	if v.External {
		b.WriteString("verified (external run): ")
	} else {
		b.WriteString("verified (external evidence): ")
	}
	b.WriteString("evidence=" + v.EvidenceID)
	b.WriteString(" model=" + v.ModelID)
	if v.ModelVersion != "" {
		b.WriteString("@" + v.ModelVersion)
	}
	b.WriteString(" schema=" + v.SchemaVersion)
	if build := buildNote(v); build != "" {
		b.WriteString(" build=" + build)
	}
	b.WriteString(" scope=" + v.Scope)
	return b.String()
}

func buildNote(v Verified) string {
	var parts []string
	if len(v.Tags) > 0 {
		parts = append(parts, "tags:"+strings.Join(v.Tags, ","))
	}
	if v.GOOS != "" || v.GOARCH != "" {
		parts = append(parts, v.GOOS+"/"+v.GOARCH)
	}
	return strings.Join(parts, ";")
}

// Apply sets the finding to "verified" and records the evidence in Detail (the
// findings schema v1 has no dedicated proof annotation field; see docs/PROOF_INTEGRATION.md). It
// does nothing to the fingerprint: evidence and detail are not part of it. It
// must only be called with a Verified that Match or External returned.
func Apply(f *finding.Finding, v Verified) {
	f.Evidence = EvidenceVerified
	ann := Annotation(v)
	switch {
	case strings.Contains(f.Detail, ann):
	case f.Detail == "":
		f.Detail = ann
	default:
		f.Detail += "; " + ann
	}
}

// Upgrade raises findings to "verified" where evidence in ix proves the
// finding's function for the exact bytes of its file. It changes fs in place
// (Evidence and Detail only) and reports what it did.
//
// readFile gives the bytes of a repo-relative slash path; it is called at most
// once per path. A nil ix leaves every finding untouched: with no evidence
// there is nothing to verify, never an error.
func Upgrade(fs []finding.Finding, readFile Reader, ix *Index) Report {
	var rep Report
	if ix == nil || ix.Len() == 0 || readFile == nil {
		for i := range fs {
			if fs[i].Evidence == EvidenceVerified {
				rep.UnbackedVerified = append(rep.UnbackedVerified, i)
			}
		}
		rep.NoEvidence = len(fs)
		return rep
	}
	type cached struct {
		b   []byte
		err error
	}
	cache := map[string]cached{}
	read := func(p string) ([]byte, error) {
		if c, ok := cache[p]; ok {
			return c.b, c.err
		}
		b, err := readFile(p)
		cache[p] = cached{b, err}
		return b, err
	}
	for i := range fs {
		f := &fs[i]
		// Cheap pre-filter: skip without reading the file when no evidence can
		// apply, so a large scan does not read every file twice.
		if !candidate(*f, ix) {
			rep.NoEvidence++
			if f.Evidence == EvidenceVerified {
				rep.UnbackedVerified = append(rep.UnbackedVerified, i)
			}
			continue
		}
		src, err := read(f.File)
		if err != nil {
			rep.ReadErrors = append(rep.ReadErrors, Skipped{Index: i, File: f.File, Function: f.Function, Reason: "cannot read the file: " + err.Error()})
			if f.Evidence == EvidenceVerified {
				rep.UnbackedVerified = append(rep.UnbackedVerified, i)
			}
			continue
		}
		v, kind, why := match(*f, src, ix, read)
		if v != nil {
			Apply(f, *v)
			rep.Upgraded = append(rep.Upgraded, Applied{Index: i, File: f.File, Function: f.Function, Verified: *v})
			continue
		}
		if f.Evidence == EvidenceVerified {
			rep.UnbackedVerified = append(rep.UnbackedVerified, i)
		}
		if kind >= missNearby {
			rep.Skipped = append(rep.Skipped, Skipped{Index: i, File: f.File, Function: f.Function, Reason: why, Stale: kind == missStale})
		} else {
			rep.NoEvidence++
		}
	}
	return rep
}

// candidate is true when some evidence names this finding's language and
// function, the only case in which the file is worth reading.
func candidate(f finding.Finding, ix *Index) bool {
	if f.Function == "" || cleanRel(f.File) != "" {
		return false
	}
	lang, ok := LanguageOf(f.File)
	if !ok {
		return false
	}
	return len(ix.byKey[lang+"\x00"+symbolKey(lang, f.Function)]) > 0
}
