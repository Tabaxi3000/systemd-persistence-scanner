/*
cloudinit.go

Scans cloud-init user-data and per-boot scripts for persistence

Cloud-init runs on first boot (and optionally every boot) in cloud VMs.
User-data scripts and the per-boot/per-instance script directories run
arbitrary commands as root, making them a cloud-specific persistence
surface. This scanner runs those scripts through the suspicious pattern
engine to catch network tools, encoded payloads, and download-and-execute
chains.

MITRE ATT&CK:
  T1078.004 - Valid Accounts: Cloud Accounts
*/

package scanner

import (
	"sentinel/pkg/types"
)

const (
	cloudInitScannerName = "cloud-init"
	mitreCloudInit       = "T1078.004"
)

var cloudInitScriptDirs = []string{
	"/var/lib/cloud/instance/scripts",
	"/var/lib/cloud/scripts/per-boot",
	"/var/lib/cloud/scripts/per-instance",
	"/var/lib/cloud/scripts/per-once",
}

var cloudInitFiles = []string{
	"/var/lib/cloud/instance/user-data.txt",
	"/var/lib/cloud/instance/cloud-config.txt",
}

func init() {
	Register(&CloudInitScanner{})
}

type CloudInitScanner struct{}

func (c *CloudInitScanner) Name() string {
	return cloudInitScannerName
}

func (c *CloudInitScanner) Scan(root string) []types.Finding {
	var findings []types.Finding

	for _, dir := range cloudInitScriptDirs {
		resolved := ResolveRoot(root, dir)
		for _, path := range ListFiles(resolved) {
			findings = append(findings, c.scanScript(path)...)
		}
	}

	for _, file := range cloudInitFiles {
		resolved := ResolveRoot(root, file)
		if FileExists(resolved) {
			findings = append(findings, c.scanScript(resolved)...)
		}
	}

	return findings
}

func (c *CloudInitScanner) scanScript(path string) []types.Finding {
	findings := ScanFileForPatterns(
		path, cloudInitScannerName, mitreCloudInit,
	)

	if IsWorldWritable(path) {
		findings = append(findings, types.Finding{
			Scanner:  cloudInitScannerName,
			Severity: types.SeverityMedium,
			Title:    "World-writable cloud-init script",
			Path:     path,
			Evidence: "Any user can modify this boot-time script",
			MITRE:    mitreCloudInit,
		})
	}

	return findings
}
