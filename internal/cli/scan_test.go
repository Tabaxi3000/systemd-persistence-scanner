/*
scan_test.go
*/

package cli

import (
	"testing"

	"sentinel/pkg/types"
)

func TestValidateFailOn(t *testing.T) {
	defer func() { flagFailOn = "" }()

	for _, s := range []string{"", "info", "low", "medium", "high", "critical"} {
		flagFailOn = s
		if err := validateFailOn(); err != nil {
			t.Errorf("validateFailOn(%q) unexpected error: %v", s, err)
		}
	}

	flagFailOn = "bogus"
	if err := validateFailOn(); err == nil {
		t.Error("validateFailOn(bogus) should return an error")
	}
}

func TestEvaluateFailOn(t *testing.T) {
	defer func() { flagFailOn = ""; exitCode = exitClean }()

	findings := []types.Finding{
		{Severity: types.SeverityHigh},
		{Severity: types.SeverityLow},
	}

	cases := []struct {
		failOn string
		want   int
	}{
		{"", exitClean},         // disabled
		{"critical", exitClean}, // nothing that severe
		{"high", exitFindings},  // one high finding
		{"low", exitFindings},   // low threshold, high qualifies
	}

	for _, c := range cases {
		exitCode = exitClean
		flagFailOn = c.failOn
		evaluateFailOn(findings)
		if exitCode != c.want {
			t.Errorf(
				"fail-on=%q: exitCode = %d, want %d",
				c.failOn, exitCode, c.want,
			)
		}
	}
}
