// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/iscsicredentials"
	"golang.org/x/sys/unix"
)

func proveCHAPRotationReview(ctx context.Context, credentials, secret []byte) error {
	if err := seed(ctx, credentials, managementPolicy, false); err != nil {
		return err
	}
	if err := expectCHAPReview(ctx, "missing-directory", 0, false, false); err != nil {
		return err
	}
	if err := os.Mkdir(chapStage, 0700); err != nil {
		return err
	}
	if err := expectCHAPReview(ctx, "initial-stage-present", 0, false, false); err != nil {
		return err
	}
	if err := os.Remove(chapStage); err != nil {
		return err
	}
	if err := os.WriteFile(proof, []byte(managementPolicy), 0600); err != nil {
		return err
	}
	if err := prepareStorageApproval(0); err != nil {
		return err
	}
	if err := provisionFixtureISCSICredentials(ctx, secret); err != nil {
		return err
	}
	if err := proveInitialCHAPRecovery(ctx, secret); err != nil {
		return err
	}
	if err := expectCHAPReview(ctx, "current-observed", 1, false, false); err != nil {
		return err
	}
	if err := proveCHAPReviewAndResume(ctx, secret); err != nil {
		return err
	}
	if err := publishInitGrant(ctx, proof, nil); err != nil {
		return err
	}
	if err := runInitHook(ctx, "start"); err != nil {
		return err
	}
	_, probeErr := observeHTTPS(ctx, credentials)
	var output bytes.Buffer
	var exit *exec.ExitError
	reviewErr := requestCHAPReview(ctx, &output)
	if !errors.As(reviewErr, &exit) || ctx.Err() != nil || output.Len() != 0 {
		return errors.New("credential review accepted a live boot grant")
	}
	if err := errors.Join(probeErr, runInitHook(ctx, "stop"), runtimeAbsent(), withdrawInitGrant(ctx)); err != nil {
		return err
	}
	fmt.Println("PHANTOWD_RC0_CHAP_ROTATION_REVIEW missing=observed initial=observed before_rename=refused after_rename=observed stage=retained inode=retained resumed=verified live=refused https=authenticated")
	fmt.Println("PHANTOWD_RC0_CHAP_STAGE_PUBLICATION exact=verified mismatch=refused same_object=refused staged_inode=retained retry=verified confirmation=separate")
	fmt.Println("PHANTOWD_RC0_CHAP_BOOT_STATUS published=stopped stage=review intent=review invalid=review evidence=retained recovery=stopped")
	return nil
}

func proveCHAPReviewAndResume(ctx context.Context, secret []byte) error {
	const current = chapRole + "/" + iscsicredentials.CurrentFile
	const intent = chapRole + "/.chap-secrets.intent"
	const pending = chapRole + "/.chap-secrets.pending"
	incoming, outgoing := fixtureCHAPValues(secret)
	rotatedIn, rotatedOut := fixtureCHAPValues(append([]byte("rotation:"), secret...))
	private := []string{incoming, outgoing, rotatedIn, rotatedOut}
	base := func() []byte {
		return fmt.Appendf(nil, `{"format":"phantowd-chap-credentials","schema_version":1,"revision":1,"entries":[{"ref":"incoming","secret":%q},{"ref":"outgoing","secret":%q}]}`, incoming, outgoing)
	}
	next := func() []byte {
		return fmt.Appendf(nil, `{"format":"phantowd-chap-credentials","schema_version":1,"revision":2,"entries":[{"ref":"incoming","secret":%q},{"ref":"outgoing","secret":%q}]}`, rotatedIn, rotatedOut)
	}
	resume := func() error {
		cmd := exec.CommandContext(ctx, api, "--resume-rc0-iscsi-rotation", "--nas-installation-id", install, "--expected-iscsi-credential-revision", "1")
		return runFixtureCHAPCommand(cmd, proof, next(), private...)
	}
	if err := os.WriteFile(intent, nil, 0600); err != nil {
		return err
	}
	if err := os.WriteFile(pending, next(), 0600); err != nil {
		return err
	}
	var stageBefore, intentBefore, after unix.Stat_t
	if err := errors.Join(unix.Stat(pending, &stageBefore), unix.Stat(intent, &intentBefore)); err != nil {
		return err
	}
	if err := expectCHAPReview(ctx, "stage-present", 1, true, true); err != nil {
		return err
	}
	if err := checkStoppedCHAPStatus(ctx, "review-required", "iscsi-credentials-rotation-unconfirmed"); err != nil {
		return err
	}
	var exit *exec.ExitError
	if err := resume(); !errors.As(err, &exit) || ctx.Err() != nil {
		return errors.New("CHAP resume accepted a replacement before rename")
	}
	if unix.Stat(pending, &after) != nil || after != stageBefore || unix.Stat(intent, &after) != nil || after != intentBefore {
		return errors.New("CHAP review or refused resumption changed retained publication evidence")
	}
	wrong := bytes.Replace(next(), []byte(rotatedIn), []byte(incoming), 1)
	if !errors.As(runFixtureCHAPStagePublication(ctx, base(), wrong, false, private...), &exit) ||
		!errors.As(runFixtureCHAPStagePublication(ctx, base(), next(), true, private...), &exit) || ctx.Err() != nil {
		return errors.New("CHAP stage publication accepted different bytes or an aliased approval")
	}
	if unix.Stat(pending, &after) != nil || after != stageBefore || unix.Stat(intent, &after) != nil || after != intentBefore {
		return errors.New("a refused CHAP stage publication changed retained evidence")
	}
	for range 2 {
		if err := runFixtureCHAPStagePublication(ctx, base(), next(), false, private...); err != nil {
			return err
		}
	}
	var published unix.Stat_t
	if err := unix.Stat(current, &published); err != nil || published.Dev != stageBefore.Dev || published.Ino != stageBefore.Ino {
		return errors.New("CHAP stage publication replaced the original inode")
	}
	if err := expectCHAPReview(ctx, "intent-present", 2, false, true); err != nil {
		return err
	}
	if err := checkStoppedCHAPStatus(ctx, "review-required", "iscsi-credentials-rotation-unconfirmed"); err != nil {
		return err
	}
	if unix.Stat(intent, &after) != nil || after != intentBefore {
		return errors.New("CHAP review changed the retained intent")
	}
	if err := resume(); err != nil {
		return err
	}
	if err := expectCHAPReview(ctx, "current-observed", 2, false, false); err != nil {
		return err
	}
	if unix.Stat(current, &after) != nil || after != published || unix.Lstat(intent, &after) != unix.ENOENT {
		return errors.New("CHAP recovery replaced the approved inode or left the intent")
	}
	if err := checkStoppedCHAPStatus(ctx, "stopped", ""); err != nil {
		return err
	}
	if err := checkInvalidPublishedCHAPStatus(ctx, current); err != nil {
		return err
	}
	return checkStoppedCHAPStatus(ctx, "stopped", "")
}

func checkStoppedCHAPStatus(ctx context.Context, state, reason string) (result error) {
	if err := publishInitGrant(ctx, proof, nil); err != nil {
		return err
	}
	defer func() { result = errors.Join(result, withdrawInitGrant(ctx)) }()
	if err := checkInitStatus(ctx, state, reason); err != nil {
		return err
	}
	return runtimeAbsent()
}

func checkInvalidPublishedCHAPStatus(ctx context.Context, current string) (result error) {
	const retained = root + "/.chap-fixture-original"
	if err := os.Rename(current, retained); err != nil {
		return err
	}
	defer func() { result = errors.Join(result, os.Rename(retained, current)) }()
	if err := os.WriteFile(current, nil, 0600); err != nil {
		return err
	}
	var before, after unix.Stat_t
	if err := unix.Lstat(current, &before); err != nil {
		return err
	}
	if err := checkStoppedCHAPStatus(ctx, "review-required", "iscsi-credentials-unconfirmed"); err != nil {
		return err
	}
	if unix.Lstat(current, &after) != nil || after != before {
		return errors.New("CHAP boot status changed the invalid published record")
	}
	return nil
}

func requestCHAPReview(ctx context.Context, output *bytes.Buffer) error {
	cmd := exec.CommandContext(ctx, api, "--review-rc0-iscsi-rotation")
	cmd.Stdout = output
	return provision(ctx, cmd, root, nil)
}

func expectCHAPReview(ctx context.Context, state string, revision uint64, stage, intent bool) error {
	var output bytes.Buffer
	if err := requestCHAPReview(ctx, &output); err != nil {
		return err
	}
	var current string
	if revision != 0 {
		current = fmt.Sprintf(`,"current_revision":%d`, revision)
	}
	want := fmt.Sprintf("{\"schema_version\":1,\"state\":%q%s,\"stage_present\":%t,\"intent_present\":%t}\n", state, current, stage, intent)
	if output.String() != want {
		return errors.New("CHAP publication review returned unexpected evidence")
	}
	return nil
}
