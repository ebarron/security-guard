package main

import (
	"os"

	"github.com/ebarron/security-guard/internal/guard"
)

func main() {
	info, _ := os.Stdout.Stat()
	isTTY := info != nil && info.Mode()&os.ModeCharDevice != 0
	os.Exit(guard.RunCLI(os.Args[1:], os.Stdout, isTTY))
}
