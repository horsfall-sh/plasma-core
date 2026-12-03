// Command bus-upgrade is the A-151 upgrade driver.
package main

import (
	"fmt"
	"os"
)

// No phase is implemented yet. Every invocation fails, so that no caller can
// read this binary's exit status as a phase that passed.
func main() {
	fmt.Fprintln(os.Stderr, "bus-upgrade: no phase is implemented yet (plan, rehearse, apply, rollback, teardown, status)")
	os.Exit(2)
}
