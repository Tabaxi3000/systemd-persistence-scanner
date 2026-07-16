/*
docker.go

Scans Docker configuration for insecure and persistence-enabling settings

Checks /etc/docker/daemon.json for an exposed/unauthenticated daemon
socket and insecure registries, and inspects docker.service systemd
drop-in overrides for suspicious ExecStart content. Attackers abuse
--restart=always containers, bind mounts into /etc/cron.d, and an
exposed TCP daemon API (port 2375) as durable footholds.

MITRE ATT&CK:
  T1610 - Deploy Container
*/

package scanner

import (
	"encoding/json"
	"os"
	"strings"

	"sentinel/pkg/types"
)

const (
	dockerScannerName = "docker"
	mitreDocker       = "T1610"
)

func init() {
	Register(&DockerScanner{})
}

type DockerScanner struct{}

func (d *DockerScanner) Name() string {
	return dockerScannerName
}

// dockerDaemonConfig mirrors the subset of daemon.json we inspect. Pointer
// bools distinguish "explicitly false" from "unset".
type dockerDaemonConfig struct {
	Hosts              []string `json:"hosts"`
	InsecureRegistries []string `json:"insecure-registries"`
	TLS                *bool    `json:"tls"`
	TLSVerify          *bool    `json:"tlsverify"`
}

func (d *DockerScanner) Scan(root string) []types.Finding {
	var findings []types.Finding

	daemonPath := ResolveRoot(root, "/etc/docker/daemon.json")
	findings = append(findings, d.scanDaemonConfig(daemonPath)...)

	dropInDir := ResolveRoot(
		root, "/etc/systemd/system/docker.service.d",
	)
	for _, path := range ListFiles(dropInDir) {
		findings = append(
			findings,
			ScanFileForPatterns(path, dockerScannerName, mitreDocker)...,
		)
	}

	return findings
}

func (d *DockerScanner) scanDaemonConfig(path string) []types.Finding {
	data, err := os.ReadFile(path) //nolint:gosec
	if err != nil {
		return nil
	}

	var findings []types.Finding

	var cfg dockerDaemonConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return []types.Finding{{
			Scanner:  dockerScannerName,
			Severity: types.SeverityLow,
			Title:    "Malformed Docker daemon.json",
			Path:     path,
			Evidence: "daemon.json is not valid JSON: " + err.Error(),
			MITRE:    mitreDocker,
		}}
	}

	findings = append(findings, d.checkExposedDaemon(path, cfg)...)

	if len(cfg.InsecureRegistries) > 0 {
		findings = append(findings, types.Finding{
			Scanner:  dockerScannerName,
			Severity: types.SeverityHigh,
			Title:    "Insecure Docker registry configured",
			Path:     path,
			Evidence: "insecure-registries: " +
				strings.Join(cfg.InsecureRegistries, ", "),
			MITRE: mitreDocker,
		})
	}

	if IsWorldWritable(path) {
		findings = append(findings, types.Finding{
			Scanner:  dockerScannerName,
			Severity: types.SeverityMedium,
			Title:    "World-writable Docker daemon.json",
			Path:     path,
			Evidence: "Any user can reconfigure the Docker daemon",
			MITRE:    mitreDocker,
		})
	}

	return findings
}

func (d *DockerScanner) checkExposedDaemon(
	path string, cfg dockerDaemonConfig,
) []types.Finding {
	var tcpHost string
	for _, h := range cfg.Hosts {
		if strings.HasPrefix(h, "tcp://") {
			tcpHost = h
			break
		}
	}
	if tcpHost == "" {
		return nil
	}

	tlsEnabled := (cfg.TLS != nil && *cfg.TLS) ||
		(cfg.TLSVerify != nil && *cfg.TLSVerify)

	if !tlsEnabled {
		return []types.Finding{{
			Scanner:  dockerScannerName,
			Severity: types.SeverityCritical,
			Title:    "Docker daemon exposed over TCP without TLS",
			Path:     path,
			Evidence: "hosts: " + tcpHost +
				" (unauthenticated remote root access)",
			MITRE: mitreDocker,
		}}
	}

	return []types.Finding{{
		Scanner:  dockerScannerName,
		Severity: types.SeverityMedium,
		Title:    "Docker daemon exposed over TCP",
		Path:     path,
		Evidence: "hosts: " + tcpHost + " (TLS enabled)",
		MITRE:    mitreDocker,
	}}
}
