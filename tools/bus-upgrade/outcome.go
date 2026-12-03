package main

import (
	"fmt"
	"regexp"
	"strings"
)

// ServerDryRun is what `kubectl apply --dry-run=server` appends to every line.
const ServerDryRun = " (server dry run)"

// Outcomes counts the lines of one `kubectl apply`.
type Outcomes struct{ Created, Configured, Unchanged int }

// CountOutcomes matches every line with the dry-run suffix as a parameter
// (sauron F8). A line it cannot explain, or no line at all, is an error: a
// partial count would read as a smaller change than the one made.
func CountOutcomes(out, suffix string) (Outcomes, error) {
	re := regexp.MustCompile(`^\S+ (created|configured|unchanged)` + regexp.QuoteMeta(suffix) + `$`)
	var n Outcomes
	if strings.TrimSpace(out) == "" {
		return n, fmt.Errorf("no outcome lines")
	}
	for _, line := range strings.Split(strings.TrimRight(out, "\n"), "\n") {
		m := re.FindStringSubmatch(line)
		if m == nil {
			return Outcomes{}, fmt.Errorf("unexplained apply line %q", line)
		}
		switch m[1] {
		case "created":
			n.Created++
		case "configured":
			n.Configured++
		default:
			n.Unchanged++
		}
	}
	return n, nil
}
