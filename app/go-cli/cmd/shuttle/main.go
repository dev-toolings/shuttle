package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/dev-toolings/deploy-shuttle/go-cli/internal/cli"
)

func main() {
	command := cli.NewRootCommand()
	if filepath.Base(os.Args[0]) == "shuttle-root" {
		command = cli.NewRootHelperCommand()
	}
	if err := command.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
