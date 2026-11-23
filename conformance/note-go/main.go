// SPDX-License-Identifier: AGPL-3.0-only

// Independent verifier for plasma-core checkpoint notes (acceptance A3.2), using Go's reference
// implementation of the signed-note format (golang.org/x/mod/sumdb/note). It shares no code with
// the Rust crates.
//
//	go run . <note file> <verifier key>...
//
// A verifier key is "name+<hex key id>+<base64(0x01 || ed25519 pubkey)>" (sumdb/note format;
// plasma_core_proto::checkpoint::go_verifier_key prints it). Exits 0 and prints the signer names when
// at least one known signature verifies and no known signature fails; exits 1 otherwise.
package main

import (
	"fmt"
	"os"

	"golang.org/x/mod/sumdb/note"
)

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: note-go <note file> <verifier key>...")
		os.Exit(2)
	}
	msg, err := os.ReadFile(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	var verifiers []note.Verifier
	for _, k := range os.Args[2:] {
		v, err := note.NewVerifier(k)
		if err != nil {
			fmt.Fprintln(os.Stderr, "bad verifier key:", err)
			os.Exit(2)
		}
		verifiers = append(verifiers, v)
	}
	n, err := note.Open(msg, note.VerifierList(verifiers...))
	if err != nil {
		fmt.Fprintln(os.Stderr, "REJECT:", err)
		os.Exit(1)
	}
	for _, s := range n.Sigs {
		fmt.Println("verified:", s.Name)
	}
	fmt.Printf("text: %q\n", n.Text)
}
