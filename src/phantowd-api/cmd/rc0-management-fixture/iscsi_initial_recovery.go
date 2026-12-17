// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/iscsicredentials"
	"golang.org/x/sys/unix"
)

func proveInitialCHAPRecovery(ctx context.Context, secret []byte) error {
	const staged = chapStage + "/" + iscsicredentials.CurrentFile
	const intent = chapStage + "/.chap-secrets.intent"
	const pending = chapStage + "/.chap-secrets.pending"
	const current = chapRole + "/" + iscsicredentials.CurrentFile
	const publishedIntent = chapRole + "/.chap-secrets.intent"
	incoming, outgoing := fixtureCHAPValues(secret)
	initial := func(first, second string) []byte {
		return fmt.Appendf(nil, `{"format":"phantowd-chap-credentials","schema_version":1,"revision":1,"entries":[{"ref":"incoming","secret":%q},{"ref":"outgoing","secret":%q}]}`, first, second)
	}
	resume := func(contents []byte) error {
		cmd := exec.CommandContext(ctx, api, "--resume-rc0-iscsi-provisioning", "--nas-installation-id", install)
		return runFixtureCHAPCommand(cmd, proof, contents, incoming, outgoing)
	}
	refused := func(contents []byte) bool {
		var exit *exec.ExitError
		return errors.As(resume(contents), &exit) && ctx.Err() == nil
	}
	// Recreate the role layout after the private record rename and before
	// the initial directory publication, using the provisioner's actual bytes.
	if err := os.Rename(chapRole, chapStage); err != nil {
		return err
	}
	if err := os.WriteFile(intent, nil, 0600); err != nil {
		return err
	}
	var before, after unix.Stat_t
	if err := unix.Stat(staged, &before); err != nil {
		return err
	}
	if !refused(initial(outgoing, incoming)) || unix.Lstat(intent, &after) != nil ||
		unix.Stat(staged, &after) != nil || after != before || unix.Lstat(chapRole, &after) != unix.ENOENT {
		return errors.New("initial CHAP recovery changed a stage with different approved values")
	}
	if err := os.WriteFile(pending, nil, 0600); err != nil {
		return err
	}
	if !refused(initial(incoming, outgoing)) || unix.Lstat(pending, &after) != nil ||
		unix.Lstat(intent, &after) != nil || unix.Lstat(chapRole, &after) != unix.ENOENT {
		return errors.New("initial CHAP recovery published or discarded unresolved evidence")
	}
	if err := os.Remove(pending); err != nil {
		return err
	}
	if err := resume(initial(incoming, outgoing)); err != nil {
		return err
	}
	if unix.Stat(current, &after) != nil || after != before || unix.Lstat(chapStage, &after) != unix.ENOENT ||
		unix.Lstat(publishedIntent, &after) != unix.ENOENT {
		return errors.New("initial CHAP recovery failed to publish the original credential inode")
	}
	if err := os.WriteFile(publishedIntent, nil, 0600); err != nil {
		return err
	}
	if !refused(initial(incoming, outgoing)) || unix.Lstat(publishedIntent, &after) != nil {
		return errors.New("initial CHAP recovery accepted outstanding intent in the published role")
	}
	if err := os.Remove(publishedIntent); err != nil {
		return err
	}
	if err := resume(initial(incoming, outgoing)); err != nil {
		return err
	}
	if err := publishInitGrant(ctx, proof, nil); err != nil {
		return err
	}
	if !refused(initial(incoming, outgoing)) || unix.Stat(current, &after) != nil || after != before {
		return errors.New("initial CHAP recovery accepted a published boot grant or changed the credential inode")
	}
	if err := withdrawInitGrant(ctx); err != nil {
		return err
	}
	fmt.Println("PHANTOWD_RC0_CHAP_INITIAL_RECOVERY stage=published intent=retired inode=retained wrong_values=refused pending=retained published_intent=retained retry=verified active_grant=refused")
	return nil
}
