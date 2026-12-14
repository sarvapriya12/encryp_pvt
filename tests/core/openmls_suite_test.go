package core_test

import (
	"testing"
)

func TestOpenMLSSuiteSelectionAndNearMiss(t *testing.T) {
	t.Parallel()
	dir := resolveTree(t, map[string]string{"suite.rs": `use openmls::prelude::*;
const SUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
fn create() { MlsGroup::builder().ciphersuite(SUITE); }
fn package() { KeyPackage::builder().build(SUITE, provider, signer, credential); }
fn unrelated() { OtherGroup::builder().ciphersuite(SUITE); }
`})
	fs, _ := suppressFindings(t, dir, "--no-signals")
	for _, line := range []int{3, 4} {
		algorithms := map[string]bool{}
		for _, f := range fs {
			if f.File == "suite.rs" && f.Line == line {
				algorithms[f.Algorithm] = true
			}
		}
		if !algorithms["X25519"] || !algorithms["Ed25519"] {
			t.Errorf("line %d did not decompose MLS suite: %v", line, algorithms)
		}
	}
	for _, f := range fs {
		if f.File == "suite.rs" && f.Line == 5 {
			t.Errorf("near miss matched: %+v", f)
		}
	}
}
