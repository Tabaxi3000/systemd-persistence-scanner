/*
cloudinit_test.go
*/

package scanner

import (
	"path/filepath"
	"testing"

	"sentinel/pkg/types"
)

func cloudInitFixture(name string) string {
	return filepath.Join(testdataDir(), "cloudinit", name)
}

func TestCloudInitScanner_CleanUserData(t *testing.T) {
	c := &CloudInitScanner{}
	findings := c.scanScript(cloudInitFixture("clean-userdata"))
	if len(findings) != 0 {
		t.Errorf("clean user-data produced %d findings, want 0", len(findings))
		for _, f := range findings {
			t.Logf("  %s: %s", f.Title, f.Evidence)
		}
	}
}

func TestCloudInitScanner_MaliciousUserData(t *testing.T) {
	c := &CloudInitScanner{}
	findings := c.scanScript(cloudInitFixture("malicious-userdata"))

	if len(findings) < 2 {
		t.Fatalf("malicious user-data: got %d findings, want >= 2", len(findings))
	}

	var hasHigh bool
	for _, f := range findings {
		if f.Severity >= types.SeverityHigh {
			hasHigh = true
		}
		if f.MITRE != mitreCloudInit {
			t.Errorf("MITRE = %q, want %q", f.MITRE, mitreCloudInit)
		}
		if f.Scanner != cloudInitScannerName {
			t.Errorf("Scanner = %q, want %q", f.Scanner, cloudInitScannerName)
		}
	}
	if !hasHigh {
		t.Error("expected a high+ finding for the download-and-execute chain")
	}
}

func TestCloudInitScanner_Registered(t *testing.T) {
	for _, s := range All() {
		if s.Name() == cloudInitScannerName {
			return
		}
	}
	t.Error("cloud-init scanner not registered")
}
