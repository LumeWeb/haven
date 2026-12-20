//go:build cgo

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"

	"go.lumeweb.com/haven/internal/host"
	"go.lumeweb.com/haven/internal/logging"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/urfave/cli/v3"
	"go.lumeweb.com/hearth/core"
)

type application interface {
	Run(context.Context, net.Listener) error
	Close() error
}

type commandOptions interface {
	flags() []cli.Flag
	validate() error
	config() (host.Config, error)
	execute(context.Context, host.Config) error
}

func runCommand(ctx context.Context, cmd *cli.Command, options commandOptions) error {
	if err := requireNoArgs(cmd); err != nil {
		return err
	}
	if err := options.validate(); err != nil {
		return err
	}
	config, err := options.config()
	if err != nil {
		return err
	}
	config.Logger = logging.FromContext(ctx)
	return options.execute(ctx, config)
}

func runListener(ctx context.Context, app application, address, message string) error {
	listener, err := net.Listen("tcp", address)
	if err != nil {
		_ = app.Close()
		return err
	}
	defer func() { _ = listener.Close() }()
	_, _ = fmt.Fprintf(os.Stdout, message, listener.Addr())
	return app.Run(ctx, listener)
}

func requireNoArgs(cmd *cli.Command) error {
	if cmd.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	return nil
}

type initOptions struct{ commonOptions }

func newInitOptions() *initOptions { return &initOptions{commonOptions: newCommonOptions()} }

func (o *initOptions) flags() []cli.Flag { return o.commonOptions.flags() }

func (o *initOptions) validate() error { return nil }

func (o *initOptions) execute(ctx context.Context, config host.Config) error {
	if err := host.Provision(ctx, config, syntax.NewTIDNow(0)); err != nil {
		return err
	}
	_, _ = fmt.Fprintln(os.Stdout, "actor initialized; public identity and event log still require serving")
	return nil
}

type prepareImportOptions struct {
	commonOptions
	sourceEndpoint string
	sourceAuthPath string
}

func newPrepareImportOptions() *prepareImportOptions {
	return &prepareImportOptions{commonOptions: newCommonOptions()}
}

func (o *prepareImportOptions) flags() []cli.Flag {
	flags := o.commonOptions.flags()
	return append(flags,
		&cli.StringFlag{Name: "source-endpoint", Usage: "fixed published source HTTPS PDS endpoint for prepare-import", Destination: &o.sourceEndpoint},
		&cli.StringFlag{Name: "source-auth-file", Usage: "private source-signed createAccount service JWT for prepare-import", Destination: &o.sourceAuthPath},
	)
}

func (o *prepareImportOptions) validate() error {
	if o.sourceEndpoint == "" || o.sourceAuthPath == "" {
		return errors.New("prepare-import requires source-endpoint and source-auth-file")
	}
	return nil
}

func (o *prepareImportOptions) execute(ctx context.Context, config host.Config) error {
	proof, err := privateFile(o.sourceAuthPath, 8192)
	if err != nil {
		return fmt.Errorf("source-auth-file: %w", err)
	}
	if err = host.PrepareImport(ctx, config, o.sourceEndpoint, trimmedSecret(proof), syntax.NewTIDNow(0)); err != nil {
		return err
	}
	_, _ = fmt.Fprintln(os.Stdout, "actor prepared, unpublished and inactive; normal serve remains disabled until verified activation")
	return nil
}

type importRepoOptions struct {
	commonOptions
	sourceCARPath string
	importID      string
}

func newImportRepoOptions() *importRepoOptions {
	return &importRepoOptions{commonOptions: newCommonOptions()}
}

func (o *importRepoOptions) flags() []cli.Flag {
	flags := o.commonOptions.flags()
	return append(flags,
		&cli.StringFlag{Name: "source-car-file", Usage: "private bounded source repository CAR for import-repo", Destination: &o.sourceCARPath},
		&cli.StringFlag{Name: "import-id", Usage: "stable idempotent import request ID for import-repo or activate-import", Destination: &o.importID},
	)
}

func (o *importRepoOptions) validate() error {
	if o.sourceCARPath == "" || o.importID == "" {
		return errors.New("import-repo requires source-car-file and import-id")
	}
	return nil
}

func (o *importRepoOptions) execute(ctx context.Context, config host.Config) error {
	payload, err := privateFile(o.sourceCARPath, 16<<20)
	if err != nil {
		return fmt.Errorf("source-car-file: %w", err)
	}
	receipt, err := host.ImportPrepared(ctx, config, o.importID, bytes.NewReader(payload), int64(len(payload)))
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(os.Stdout, "accepted import destination-signed head %s\n", receipt.Snapshot.Head.Commit)
	return nil
}

type activateImportOptions struct {
	commonOptions
	importID string
}

func newActivateImportOptions() *activateImportOptions {
	return &activateImportOptions{commonOptions: newCommonOptions()}
}

func (o *activateImportOptions) flags() []cli.Flag {
	flags := o.commonOptions.flags()
	return append(flags, &cli.StringFlag{Name: "import-id", Usage: "stable idempotent import request ID for activate-import", Destination: &o.importID})
}

func (o *activateImportOptions) validate() error {
	if o.importID == "" {
		return errors.New("activate-import requires import-id")
	}
	return nil
}

func (o *activateImportOptions) execute(ctx context.Context, config host.Config) error {
	if err := host.ActivatePrepared(ctx, config, o.importID); err != nil {
		return err
	}
	_, _ = fmt.Fprintln(os.Stdout, "imported actor activated after published destination verification")
	return nil
}

type serveAdmissionOptions struct {
	commonOptions
	listenAddress  string
	sourceEndpoint string
}

func newServeAdmissionOptions() *serveAdmissionOptions {
	return &serveAdmissionOptions{commonOptions: newCommonOptions(), listenAddress: defaultListenAddress}
}

func (o *serveAdmissionOptions) flags() []cli.Flag {
	flags := o.commonOptions.flags()
	return append(flags,
		&cli.StringFlag{Name: "listen", Usage: "loopback listener behind trusted HTTPS", Value: defaultListenAddress, Destination: &o.listenAddress},
		&cli.StringFlag{Name: "source-endpoint", Usage: "fixed published source HTTPS PDS endpoint for serve-admission", Destination: &o.sourceEndpoint},
	)
}

func (o *serveAdmissionOptions) validate() error {
	if o.sourceEndpoint == "" {
		return errors.New("serve-admission requires source-endpoint")
	}
	return nil
}

func (o *serveAdmissionOptions) execute(ctx context.Context, config host.Config) error {
	app, err := host.OpenAdmission(ctx, config, o.sourceEndpoint)
	if err != nil {
		return err
	}
	return runListener(ctx, app, o.listenAddress, "source-authorized account admission listening on %s behind trusted HTTPS\n")
}

type serveImportOptions struct {
	commonOptions
	listenAddress string
	plcSubmit     bool
	rotationPath  string
}

func newServeImportOptions() *serveImportOptions {
	return &serveImportOptions{commonOptions: newCommonOptions(), listenAddress: defaultListenAddress}
}

func (o *serveImportOptions) flags() []cli.Flag {
	flags := o.commonOptions.flags()
	return append(flags,
		&cli.StringFlag{Name: "listen", Usage: "loopback listener behind trusted HTTPS", Value: defaultListenAddress, Destination: &o.listenAddress},
		&cli.BoolFlag{Name: "plc-submit", Usage: "enable exact PLC directory publication", Destination: &o.plcSubmit},
		&cli.StringFlag{Name: "plc-rotation-key-file", Usage: "independent private PLC rotation key file", Destination: &o.rotationPath},
	)
}

func (o *serveImportOptions) validate() error {
	if o.plcSubmit != (o.rotationPath != "") {
		return errors.New("PLC operation requires explicit rotation key and opt-in")
	}
	return nil
}

func (o *serveImportOptions) config() (host.Config, error) {
	config, err := o.commonOptions.config()
	if err != nil {
		return host.Config{}, err
	}
	config.PLCSubmit = o.plcSubmit
	config.PLCRotationKeyFile = o.rotationPath
	if o.plcSubmit {
		config.PLCOrigin = o.plcDirectory
	}
	return config, nil
}

func (o *serveImportOptions) execute(ctx context.Context, config host.Config) error {
	app, err := host.OpenPrepared(ctx, config)
	if err != nil {
		return err
	}
	return runListener(ctx, app, o.listenAddress, "prepared import listening on %s behind trusted HTTPS; no public repository routes\n")
}

type serveOptions struct {
	commonOptions
	listenAddress        string
	migrationDestination string
	appViewRaw           string
	appViewURL           string
	appView              syntax.DID
	oauth                bool
	oauthReset           bool
	plcOperator          bool
	plcSubmit            bool
	rotationPath         string
}

func newServeOptions() *serveOptions {
	return &serveOptions{commonOptions: newCommonOptions(), listenAddress: defaultListenAddress}
}

func (o *serveOptions) flags() []cli.Flag {
	flags := o.commonOptions.flags()
	return append(flags,
		&cli.StringFlag{Name: "listen", Usage: "loopback listener behind trusted HTTPS", Value: defaultListenAddress, Destination: &o.listenAddress},
		&cli.StringFlag{Name: "migration-destination", Usage: "optional fixed destination service DID for owner-only outbound getServiceAuth", Destination: &o.migrationDestination},
		&cli.StringFlag{Name: "appview-did", Usage: "optional trusted AppView service DID", Destination: &o.appViewRaw},
		&cli.StringFlag{Name: "appview-url", Usage: "optional public HTTPS AppView origin", Destination: &o.appViewURL},
		&cli.BoolFlag{Name: "oauth", Usage: "enable OAuth authorization and protected-resource access", Destination: &o.oauth},
		&cli.BoolFlag{Name: "oauth-reset", Usage: "explicitly revoke all OAuth grants and proof state before serving after a restore", Destination: &o.oauthReset},
		&cli.BoolFlag{Name: "plc-operator", Usage: "enable private-terminal owner PLC operation confirmation", Destination: &o.plcOperator},
		&cli.BoolFlag{Name: "plc-submit", Usage: "enable exact PLC directory publication", Destination: &o.plcSubmit},
		&cli.StringFlag{Name: "plc-rotation-key-file", Usage: "independent private PLC rotation key file", Destination: &o.rotationPath},
	)
}

func (o *serveOptions) validate() error {
	if o.oauthReset && !o.oauth {
		return errors.New("oauth-reset requires serve with oauth enabled")
	}
	if o.migrationDestination != "" && !core.ValidServiceAudience(o.migrationDestination) {
		return errors.New("invalid migration-destination")
	}
	if o.appViewRaw != "" {
		var err error
		o.appView, err = syntax.ParseDID(o.appViewRaw)
		if err != nil {
			return err
		}
	}
	if (o.appView == "") != (o.appViewURL == "") {
		return errors.New("appview-did and appview-url must be configured together")
	}
	if (o.plcOperator || o.plcSubmit) != (o.rotationPath != "") {
		return errors.New("PLC operation requires explicit rotation key and opt-in")
	}
	return nil
}

func (o *serveOptions) config() (host.Config, error) {
	config, err := o.commonOptions.config()
	if err != nil {
		return host.Config{}, err
	}
	config.MigrationDestination = o.migrationDestination
	config.AppViewDID = o.appView
	config.AppViewURL = o.appViewURL
	config.OAuth = o.oauth
	config.OAuthReset = o.oauthReset
	config.PLCOperator = o.plcOperator
	config.PLCSubmit = o.plcSubmit
	config.PLCRotationKeyFile = o.rotationPath
	if o.plcOperator || o.plcSubmit {
		config.PLCOrigin = o.plcDirectory
	}
	return config, nil
}

func (o *serveOptions) execute(ctx context.Context, config host.Config) error {
	app, err := host.Open(ctx, config)
	if err != nil {
		return err
	}
	return runListener(ctx, app, o.listenAddress, "listening on %s behind trusted HTTPS\n")
}
