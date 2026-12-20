//go:build cgo

package main

import (
	"context"
	"errors"

	"github.com/urfave/cli/v3"
)

const (
	usageText = "usage: haven init|prepare-import|import-repo|activate-import|serve-admission|serve-import|serve [flags]"
	usageLine = "haven init|prepare-import|import-repo|activate-import|serve-admission|serve-import|serve [flags]"
)

func newCommand(name, usage string, options commandOptions) *cli.Command {
	return &cli.Command{
		Name:      name,
		Usage:     usage,
		UsageText: "haven " + name + " [flags]",
		Flags:     options.flags(),
		Action: func(ctx context.Context, cmd *cli.Command) error {
			return runCommand(ctx, cmd, options)
		},
	}
}

func newCLI() *cli.Command {
	init := newInitOptions()
	prepareImport := newPrepareImportOptions()
	importRepo := newImportRepoOptions()
	activateImport := newActivateImportOptions()
	serveAdmission := newServeAdmissionOptions()
	serveImport := newServeImportOptions()
	serve := newServeOptions()
	return &cli.Command{
		Name:      "haven",
		Usage:     "single-user host composed from Hearth",
		UsageText: usageLine,
		Action: func(context.Context, *cli.Command) error {
			return errors.New(usageText)
		},
		Commands: []*cli.Command{
			newCommand("init", "provision an active actor", init),
			newCommand("prepare-import", "stage an unpublished import", prepareImport),
			newCommand("import-repo", "import a private CAR", importRepo),
			newCommand("activate-import", "activate a prepared import", activateImport),
			newCommand("serve-admission", "serve source-authorized admission", serveAdmission),
			newCommand("serve-import", "serve a prepared import host", serveImport),
			newCommand("serve", "serve an active actor", serve),
		},
	}
}
