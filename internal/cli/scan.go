/*
scan.go

Scan subcommand that runs all persistence scanners

Executes every registered scanner against the target root, filters
findings by minimum severity, tallies results, and renders output
in terminal or JSON format.
*/

package cli

import (
	"fmt"
	"os"
	"time"

	"github.com/spf13/cobra"

	"sentinel/internal/config"
	"sentinel/internal/report"
	"sentinel/internal/scanner"
	"sentinel/internal/ui"
	"sentinel/pkg/types"
)

func init() {
	rootCmd.AddCommand(scanCmd)
}

var scanCmd = &cobra.Command{
	Use:   "scan",
	Short: "Scan for persistence mechanisms",
	RunE:  runScan,
}

func runScan(cmd *cobra.Command, _ []string) error {
	if err := validateFailOn(); err != nil {
		return err
	}

	minSev := types.ParseSeverity(flagMinSeverity)
	hostname, err := os.Hostname()
	if err != nil {
		hostname = fallbackHostname
	}

	ignoreList, err := config.LoadIgnoreFile(flagIgnoreFile)
	if err != nil {
		return err
	}

	var sp *ui.Spinner
	if !machineOutput() {
		sp = ui.NewSpinner("Scanning persistence mechanisms...")
		sp.Start()
	}

	start := time.Now()
	findings := scanner.RunAll(flagRoot)
	duration := time.Since(start)

	if sp != nil {
		sp.Stop()
	}

	findings = ignoreList.Filter(findings)
	evaluateFailOn(findings)
	filtered := filterBySeverity(findings, minSev)
	enrichHashes(filtered)

	result := types.ScanResult{
		Version:    types.Version,
		ScanTime:   start,
		Hostname:   hostname,
		Findings:   filtered,
		Summary:    types.Tally(filtered),
		DurationMs: duration.Milliseconds(),
	}

	if flagHTML {
		return report.PrintHTML(result)
	}

	if flagJSON {
		return report.PrintJSON(result)
	}

	scannerNames := make([]string, 0, len(scanner.All()))
	for _, s := range scanner.All() {
		scannerNames = append(scannerNames, s.Name())
	}

	fmt.Printf(
		"  %s Scanned %d modules across %s\n\n",
		ui.GreenBold(ui.Check),
		len(scannerNames),
		flagRoot,
	)

	report.PrintTerminal(result)
	return nil
}

// enrichHashes attaches a SHA256 to every finding above info severity that
// references a real file, so responders have a tamper-evident record. Files
// are hashed at most once even when multiple findings share a path.
func enrichHashes(findings []types.Finding) {
	if flagNoHash {
		return
	}
	cache := make(map[string]string)
	for i := range findings {
		if findings[i].Severity <= types.SeverityInfo ||
			findings[i].Path == "" {
			continue
		}
		path := findings[i].Path
		hash, ok := cache[path]
		if !ok {
			hash = scanner.HashFile(path)
			cache[path] = hash
		}
		findings[i].Hash = hash
	}
}

// validateFailOn rejects a --fail-on value that is not a known severity so
// a typo cannot silently match every finding.
func validateFailOn() error {
	switch flagFailOn {
	case "", "info", "low", "medium", "high", "critical":
		return nil
	default:
		return fmt.Errorf(
			"invalid --fail-on severity %q "+
				"(want info|low|medium|high|critical)",
			flagFailOn,
		)
	}
}

// evaluateFailOn sets the process exit code to exitFindings when any finding
// meets or exceeds the --fail-on threshold. It is independent of the display
// --min-severity filter so policy enforcement is not affected by what is shown.
func evaluateFailOn(findings []types.Finding) {
	if flagFailOn == "" {
		return
	}
	threshold := types.ParseSeverity(flagFailOn)
	for _, f := range findings {
		if f.Severity >= threshold {
			exitCode = exitFindings
			return
		}
	}
}

func filterBySeverity(
	findings []types.Finding, min types.Severity,
) []types.Finding {
	if min == types.SeverityInfo {
		return findings
	}

	var filtered []types.Finding
	for _, f := range findings {
		if f.Severity >= min {
			filtered = append(filtered, f)
		}
	}
	return filtered
}
