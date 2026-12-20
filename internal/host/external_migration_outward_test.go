//go:build cgo

package host

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"go.lumeweb.com/haven/internal/storage/sqlite"
	"github.com/bluesky-social/indigo/atproto/atcrypto"
	indigorepo "github.com/bluesky-social/indigo/atproto/repo"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"go.lumeweb.com/hearth/core"
)

func migrationOutward(ctx context.Context, t *testing.T, root string, input migrationManifest, client *http.Client, identity *acceptancePLCIdentity, middle *Application, middleConfig Config, inward *indigorepo.Commit, middlePub atcrypto.PublicKey) {
	t.Helper()
	if err := migrationWait(ctx, root, "third.admission.request"); err != nil {
		t.Fatal(err)
	}
	before, middleCARBytes := migrationCAR(ctx, t, client, middleConfig.Endpoint, middleConfig.DID, middlePub)
	if before.Data == inward.Data || before.Rev == inward.Rev {
		t.Fatal("post-inward SDK write missing before outward admission")
	}
	verifyPLCMigrationAuthority(ctx, t, client, input.PLCOrigin, middleConfig.DID, input.SourceRotation, middleConfig.Endpoint, 2)
	thirdKey, err := migrationKey(input.ThirdKey)
	if err != nil {
		t.Fatal(err)
	}
	third := Config{DID: middleConfig.DID, Handle: middleConfig.Handle, ServiceDID: syntax.DID(input.ThirdServiceDID), Endpoint: input.ThirdEndpoint, DataDir: filepath.Join(root, "third"), Key: thirdKey, Password: input.ThirdPassword, Identity: identity}
	admission, err := OpenAdmission(ctx, third, middleConfig.Endpoint)
	if err != nil {
		t.Fatalf("outward source-authorized admission: %v", err)
	}
	thirdCancel, thirdDone, err := migrationStart(ctx, 39913, admission)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if thirdCancel != nil {
			if closeErr := migrationStop(thirdCancel, thirdDone); closeErr != nil {
				t.Errorf("third shutdown: %v", closeErr)
			}
		}
	}()
	if err = migrationSignal(root, "third.admission.ready"); err != nil {
		t.Fatal(err)
	}
	if err = migrationWait(ctx, root, "third.admitted.request"); err != nil {
		t.Fatal(err)
	}
	if err = migrationStop(thirdCancel, thirdDone); err != nil {
		t.Fatal(err)
	}
	thirdCancel, thirdDone = nil, nil
	third.PLCSubmit = true
	third.PLCOrigin = input.PLCOrigin
	third.PLCClient = client
	third.PLCRotationKeyFile = filepath.Join(root, "third-rotation.key")
	prepared, err := OpenPrepared(ctx, third)
	if err != nil {
		t.Fatalf("outward prepared import open: %v", err)
	}
	thirdCancel, thirdDone, err = migrationStart(ctx, 39913, prepared)
	if err != nil {
		t.Fatal(err)
	}
	if err = migrationSignal(root, "third.prepared.ready"); err != nil {
		t.Fatal(err)
	}
	if err = migrationWait(ctx, root, "third.restart.request"); err != nil {
		t.Fatal(err)
	}
	if err = migrationStop(thirdCancel, thirdDone); err != nil {
		t.Fatal(err)
	}
	thirdCancel, thirdDone = nil, nil
	actor, err := sqlite.Open(ctx, filepath.Join(third.DataDir, "actor.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	phase, err := actor.Status(ctx)
	if err != nil || phase != core.AccountPrepared {
		t.Fatalf("outward PLC publication prematurely activated actor: %s %v", phase, err)
	}
	receipt, err := actor.AcceptedImport(ctx, "fixture-import-2")
	if err != nil || receipt.Validate() != nil || receipt.SourceKey != middlePub.DIDKey() {
		t.Fatalf("outward accepted signed source receipt missing: %v", err)
	}
	if err = actor.Close(); err != nil {
		t.Fatal(err)
	}
	prepared, err = OpenPrepared(ctx, third)
	if err != nil {
		t.Fatalf("outward prepared reopen after publication: %v", err)
	}
	thirdCancel, thirdDone, err = migrationStart(ctx, 39913, prepared)
	if err != nil {
		t.Fatal(err)
	}
	if err = migrationSignal(root, "third.restarted"); err != nil {
		t.Fatal(err)
	}
	if err = migrationWait(ctx, root, "third.activate.request"); err != nil {
		t.Fatal(err)
	}
	if err = migrationStop(thirdCancel, thirdDone); err != nil {
		t.Fatal(err)
	}
	thirdCancel, thirdDone = nil, nil
	if err = ActivatePrepared(ctx, third, "fixture-import-2"); err != nil {
		t.Fatalf("outward publication-gated activation: %v", err)
	}
	third.PLCSubmit = false
	third.PLCRotationKeyFile = ""
	third.PLCOrigin = ""
	third.PLCClient = nil
	active, err := Open(ctx, third)
	if err != nil {
		t.Fatalf("open outward destination: %v", err)
	}
	thirdCancel, thirdDone, err = migrationStart(ctx, 39913, active)
	if err != nil {
		t.Fatal(err)
	}
	thirdPub, err := thirdKey.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	imported, thirdCARBytes := migrationCAR(ctx, t, client, third.Endpoint, third.DID, thirdPub)
	if imported.Data != before.Data || imported.Rev == before.Rev || bytes.Equal(imported.Sig, before.Sig) {
		t.Fatal("outward import lost source tree or reused signed head")
	}
	middlePhase, err := middle.actor.Status(ctx)
	if err != nil || middlePhase != core.AccountDeactivated {
		t.Fatalf("outward source actor not deactivated: %s %v", middlePhase, err)
	}
	verifyPLCMigrationAuthority(ctx, t, client, input.PLCOrigin, third.DID, input.DestinationRotation, third.Endpoint, 3)
	if err = migrationSignal(root, "third.active.ready"); err != nil {
		t.Fatal(err)
	}
	if err = migrationWait(ctx, root, "finish.request"); err != nil {
		t.Fatal(err)
	}
	afterWrite, _ := migrationCAR(ctx, t, client, third.Endpoint, third.DID, thirdPub)
	if afterWrite.Data == imported.Data || afterWrite.Rev == imported.Rev {
		t.Fatal("outward destination SDK write did not change verified signed CAR")
	}
	evidence, err := json.Marshal(map[string]any{"middleCARBytes": middleCARBytes, "thirdCARBytes": thirdCARBytes, "firstHeadCID": inward.Data.String(), "middleHeadCID": before.Data.String(), "thirdHeadCID": imported.Data.String(), "outwardAfterWriteData": afterWrite.Data.String(), "outwardSignedSourceCAR": true, "outwardSignedDestinationCAR": true, "outwardPreparedReopenAfterPublication": true, "plcAcceptedOps": 3})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(root, "outward-evidence.json"), evidence, 0600); err != nil {
		t.Fatal(err)
	}
}
