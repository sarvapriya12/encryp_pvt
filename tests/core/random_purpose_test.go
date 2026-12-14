package core_test

import (
	"testing"

	"encrypinv/internal/core/finding"
)

func TestUUIDPurposeFromDestination(t *testing.T) {
	t.Parallel()
	dir := resolveTree(t, map[string]string{"a.py": `import uuid

def create_user():
    password = str(uuid.uuid4())
    row_id = str(uuid.uuid4())
    save_user(password=str(uuid.uuid4()))
`})
	fs, _ := suppressFindings(t, dir, "--no-signals")
	got := map[int]finding.Finding{}
	for _, f := range fs {
		if f.Rule == "python-uuid-uuid4" {
			got[f.Line] = f
		}
	}
	for _, line := range []int{4, 6} {
		if f := got[line]; f.Triage != finding.TriageReview || f.TriageReason != "security-destination" {
			t.Errorf("line %d security destination: %+v", line, f)
		}
	}
	if f := got[5]; f.Triage != finding.TriageBackground || f.Severity == "high" {
		t.Errorf("ordinary ID inherited security priority: %+v", f)
	}
}
