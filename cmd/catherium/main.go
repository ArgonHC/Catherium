// Command catherium is a web-based manager for Linux servers, VMs,
// containers and NAS systems.
package main

import (
	"os"

	"github.com/ArgonHC/Catherium/internal/cli"
)

func main() { os.Exit(cli.Main(os.Args[1:])) }
