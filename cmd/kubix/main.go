package main

import (
	"github.com/evan-ctrlai/kubix/internal/cli"
	"os"
)

func main() { os.Exit(cli.Run(os.Args[1:], os.Stdout, os.Stderr)) }
