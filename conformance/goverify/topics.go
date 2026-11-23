// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"errors"
	"regexp"
	"strings"
)

// §12.1 routing keys and patterns.

var wordRE = regexp.MustCompile(`^[a-z0-9_-]{1,32}$`)

func validKey(k string) error {
	if len(k) == 0 || len(k) > 128 {
		return errors.New("key length")
	}
	ws := strings.Split(k, ".")
	if len(ws) > 8 {
		return errors.New("more than 8 words")
	}
	for _, w := range ws {
		if !wordRE.MatchString(w) {
			return errors.New("bad word " + w)
		}
	}
	return nil
}

func validPattern(p string) error {
	if len(p) == 0 || len(p) > 128 {
		return errors.New("pattern length")
	}
	ws := strings.Split(p, ".")
	if len(ws) > 8 {
		return errors.New("more than 8 words")
	}
	for _, w := range ws {
		if w != "*" && w != "#" && !wordRE.MatchString(w) {
			return errors.New("bad word " + w)
		}
	}
	return nil
}

func match(pattern, key string) bool {
	return matchWords(strings.Split(pattern, "."), strings.Split(key, "."))
}

func matchWords(p, k []string) bool {
	if len(p) == 0 {
		return len(k) == 0
	}
	switch p[0] {
	case "#":
		for i := 0; i <= len(k); i++ {
			if matchWords(p[1:], k[i:]) {
				return true
			}
		}
		return false
	case "*":
		return len(k) > 0 && matchWords(p[1:], k[1:])
	}
	return len(k) > 0 && p[0] == k[0] && matchWords(p[1:], k[1:])
}
