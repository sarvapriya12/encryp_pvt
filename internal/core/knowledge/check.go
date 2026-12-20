package knowledge

import (
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strings"
	"time"
)

// CheckOptions tunes Check.
type CheckOptions struct {
	// Now is the date used for staleness; the zero value means "not checked".
	Now time.Time
	// FailOnStale turns stale entries and rules into problems instead of warnings.
	FailOnStale bool
}

// Report is the result of Check. Problems make the data unfit to ship;
// warnings are worth a look.
type Report struct {
	Files           []string `json:"files"`
	Entities        int      `json:"entities"`
	Names           int      `json:"names"`
	OIDs            int      `json:"oids"`
	Bindings        int      `json:"bindings"`
	Signals         int      `json:"signals"`
	Namespaces      int      `json:"namespaces"`
	Profiles        []string `json:"profiles"`
	Rules           int      `json:"rules"`
	UnverifiedRules int      `json:"unverified_rules"`
	Unverified      []string `json:"unverified_entities"`
	Stale           []string `json:"stale"`
	Problems        []string `json:"problems"`
	Warnings        []string `json:"warnings"`
}

// OK reports whether the data has no problems.
func (r Report) OK() bool { return len(r.Problems) == 0 }

// typesNeedingQuantum are the entity types for which a quantum status must be
// stated (own or inherited).
var typesNeedingQuantum = map[string]bool{
	"block-cipher": true, "stream-cipher": true, "aead": true, "composite-cipher": true,
	"hash": true, "xof": true, "mac": true, "kdf": true, "password-hash": true,
	"public-key": true, "signature": true, "composite-signature": true,
	"key-agreement": true, "kem": true, "composite-kem": true, "key-wrap": true,
	"curve": true, "rng": true,
}

// Check loads and validates the data under fsys, checks the lock file, and
// reports staleness and unverified facts. It never panics on bad data.
func Check(fsys fs.FS, opt CheckOptions) Report {
	var rep Report
	rep.Files, _ = dataFiles(fsys)
	kb, err := Load(fsys)
	if err != nil {
		for _, line := range strings.Split(err.Error(), "\n") {
			if line = strings.TrimSpace(line); line != "" {
				rep.Problems = append(rep.Problems, "load: "+line)
			}
		}
	}
	if kb != nil {
		rep.Entities = kb.Len()
		rep.Names = len(kb.byName)
		rep.OIDs = len(kb.byOID)
		rep.Bindings = len(kb.bindings)
		rep.Signals = len(kb.signals)
		rep.Namespaces = len(kb.namespaces)
		rep.Profiles = kb.Profiles()
		for _, id := range rep.Profiles {
			for _, r := range kb.profiles[id].Rules {
				rep.Rules++
				if !r.Verified() {
					rep.UnverifiedRules++
				}
			}
		}
		rep.Unverified = kb.Unverified()
		for _, id := range kb.IDs() {
			e := kb.entities[id]
			if typesNeedingQuantum[e.Type] && kb.EffectiveQuantum(id) == "" {
				rep.Problems = append(rep.Problems, fmt.Sprintf("%s: type %s needs a quantum status", id, e.Type))
			}
		}
		if !opt.Now.IsZero() {
			for _, id := range kb.Stale(opt.Now) {
				rep.Stale = append(rep.Stale, id)
			}
			rep.Stale = append(rep.Stale, kb.StaleRules(opt.Now)...)
			for _, s := range rep.Stale {
				msg := s + ": review_by date has passed"
				if opt.FailOnStale {
					rep.Problems = append(rep.Problems, msg)
				} else {
					rep.Warnings = append(rep.Warnings, msg)
				}
			}
		}
	}
	problems, lerr := CheckLock(fsys)
	switch {
	case lerr != nil:
		if errors.Is(lerr, fs.ErrNotExist) {
			rep.Problems = append(rep.Problems, "lock: "+LockFile+" is missing (run `encrypp-inv knowledge lock`)")
		} else {
			rep.Problems = append(rep.Problems, "lock: "+lerr.Error())
		}
	default:
		for _, p := range problems {
			rep.Problems = append(rep.Problems, "lock: "+p)
		}
	}
	sort.Strings(rep.Problems)
	sort.Strings(rep.Warnings)
	return rep
}
