//go:build !windows

package main

import (
	"fmt"
	"io"
)

func platformInit() {}

// platformCommand: the service commands belong to Windows. Here they say so.
func platformCommand(args []string, _, stderr io.Writer, _ <-chan struct{}) (int, bool) {
	switch args[0] {
	case "serve", "ctl", "install", "uninstall", "run-service":
		fmt.Fprintf(stderr, "%s works on Windows only\n", args[0])
		return 1, true
	}
	return 0, false
}
