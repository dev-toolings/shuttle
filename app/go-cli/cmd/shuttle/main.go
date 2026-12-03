package main

import (
	"context"
	"fmt"
	"github.com/dev-toolings/shuttle/app/go-cli/internal/bay"
	"os"
	"path/filepath"

	"github.com/dev-toolings/shuttle/app/go-cli/internal/cli"
)

func main() {
	if filepath.Base(os.Args[0]) == "shuttle-bay-relay" {
		if err := bay.Relay(context.Background()); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	command := cli.NewRootCommand()
	if filepath.Base(os.Args[0]) == "shuttle-root" {
		command = cli.NewRootHelperCommand()
		if os.Geteuid() != 0 && len(os.Args) == 2 && os.Args[1] == "bay-worker" {
			command = cli.NewBayWorkerCommand()
			command.SetArgs([]string{})
		}
	}
	if err := command.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
