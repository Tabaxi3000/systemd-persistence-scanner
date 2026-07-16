/*
docker_test.go
*/

package scanner

import (
	"path/filepath"
	"testing"

	"sentinel/pkg/types"
)

func dockerFixture(name string) string {
	return filepath.Join(testdataDir(), "docker", name)
}

func TestDockerScanner_CleanDaemon(t *testing.T) {
	d := &DockerScanner{}
	findings := d.scanDaemonConfig(dockerFixture("daemon-clean.json"))
	if len(findings) != 0 {
		t.Errorf("clean daemon.json produced %d findings, want 0", len(findings))
		for _, f := range findings {
			t.Logf("  %s: %s", f.Title, f.Evidence)
		}
	}
}

func TestDockerScanner_InsecureDaemon(t *testing.T) {
	d := &DockerScanner{}
	findings := d.scanDaemonConfig(dockerFixture("daemon-insecure.json"))

	var hasCritical, hasInsecureReg bool
	for _, f := range findings {
		if f.Severity == types.SeverityCritical &&
			f.Title == "Docker daemon exposed over TCP without TLS" {
			hasCritical = true
		}
		if f.Title == "Insecure Docker registry configured" {
			hasInsecureReg = true
		}
		if f.MITRE != mitreDocker {
			t.Errorf("finding MITRE = %q, want %q", f.MITRE, mitreDocker)
		}
	}

	if !hasCritical {
		t.Error("expected CRITICAL for unauthenticated TCP daemon socket")
	}
	if !hasInsecureReg {
		t.Error("expected finding for insecure-registries")
	}
}

func TestDockerScanner_TLSDaemon(t *testing.T) {
	d := &DockerScanner{}
	findings := d.scanDaemonConfig(dockerFixture("daemon-tls.json"))

	// TLS-enabled TCP socket downgrades to MEDIUM (exposed but authenticated)
	var found bool
	for _, f := range findings {
		if f.Title == "Docker daemon exposed over TCP" {
			found = true
			if f.Severity != types.SeverityMedium {
				t.Errorf("TLS daemon severity = %v, want MEDIUM", f.Severity)
			}
		}
		if f.Severity == types.SeverityCritical {
			t.Error("TLS-enabled daemon should not be CRITICAL")
		}
	}
	if !found {
		t.Error("expected an exposed-TCP finding for the TLS daemon")
	}
}

func TestDockerScanner_MissingFile(t *testing.T) {
	d := &DockerScanner{}
	findings := d.scanDaemonConfig(dockerFixture("does-not-exist.json"))
	if findings != nil {
		t.Errorf("missing daemon.json should yield nil, got %v", findings)
	}
}

func TestDockerScanner_Registered(t *testing.T) {
	for _, s := range All() {
		if s.Name() == dockerScannerName {
			return
		}
	}
	t.Error("docker scanner not registered")
}
