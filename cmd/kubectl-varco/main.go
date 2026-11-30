// Command kubectl-varco is the varco kubectl plugin. It only wires the process to the cli
// package.
package main

import (
	"os"

	"github.com/CDimonaco/varco/internal/cli"
	"github.com/CDimonaco/varco/internal/kube"
)

func main() {
	os.Exit(cli.Run(os.Args[0], os.Args[1:], os.Stdout, os.Stderr, kube.ExecRunner("kubectl")))
}
