/*
root.go

Root cobra command and global flag definitions

Defines the sentinel root command with persistent flags for JSON
output, minimum severity filtering, verbose mode, and custom scan
root. Subcommands are attached in their respective init functions.
*/

package cli

import (
	"log/slog"
	"os"

	"github.com/spf13/cobra"

	"sentinel/internal/ui"
)

const fallbackHostname = "unknown"

// Exit codes for CI/CD policy enforcement:
//
//	0 - clean (or no --fail-on threshold met)
//	1 - findings at or above the --fail-on threshold
//	2 - scan error
const (
	exitClean    = 0
	exitFindings = 1
	exitError    = 2
)

// exitCode is set by scan when the --fail-on threshold is met and read by
// Execute after the command finishes.
var exitCode = exitClean

var (
	flagJSON        bool
	flagHTML        bool
	flagMinSeverity string
	flagVerbose     bool
	flagRoot        string
	flagIgnoreFile  string
	flagFailOn      string
	flagNoHash      bool
)

// machineOutput reports whether output should be a machine/document format
// (JSON or HTML) rather than the interactive terminal view.
func machineOutput() bool {
	return flagJSON || flagHTML
}

var rootCmd = &cobra.Command{
	Use:   "sentinel",
	Short: "Linux persistence mechanism scanner",
	Long: `sentinel scans a Linux system for persistence mechanisms
across systemd, cron, shell profiles, SSH, LD_PRELOAD,
kernel modules, udev rules, init.d, XDG autostart, at jobs,
MOTD scripts, and PAM modules.`,
	PersistentPreRun: func(
		cmd *cobra.Command, args []string,
	) {
		configureLogging()
		if !machineOutput() {
			ui.PrintBanner()
		}
	},
}

func configureLogging() {
	level := slog.LevelWarn
	if flagVerbose {
		level = slog.LevelDebug
	}

	handler := slog.NewTextHandler(
		os.Stderr,
		&slog.HandlerOptions{Level: level},
	)
	slog.SetDefault(slog.New(handler))
}

func init() {
	rootCmd.PersistentFlags().BoolVar(
		&flagJSON, "json", false,
		"output results as JSON",
	)
	rootCmd.PersistentFlags().BoolVar(
		&flagHTML, "html", false,
		"output results as a self-contained HTML report",
	)
	rootCmd.PersistentFlags().StringVar(
		&flagMinSeverity, "min-severity", "info",
		"minimum severity to report (info|low|medium|high|critical)",
	)
	rootCmd.PersistentFlags().BoolVar(
		&flagVerbose, "verbose", false,
		"enable verbose logging",
	)
	rootCmd.PersistentFlags().StringVar(
		&flagRoot, "root", "/",
		"filesystem root to scan (for testing or chroot)",
	)
	rootCmd.PersistentFlags().StringVar(
		&flagIgnoreFile, "ignore-file", "",
		"path to .sentinel-ignore.yml for suppressing findings",
	)
	rootCmd.PersistentFlags().StringVar(
		&flagFailOn, "fail-on", "",
		"exit 1 if any finding is at or above this severity "+
			"(info|low|medium|high|critical)",
	)
	rootCmd.PersistentFlags().BoolVar(
		&flagNoHash, "no-hash", false,
		"skip SHA256 hashing of flagged files (faster)",
	)
}

func Execute() {
	if err := rootCmd.Execute(); err != nil {
		os.Exit(exitError)
	}
	os.Exit(exitCode)
}
