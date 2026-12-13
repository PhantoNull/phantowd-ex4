// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"strconv"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/volumeregistry"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/shareconfig"
	"golang.org/x/sys/unix"
)

const (
	fixtureRegistryRole           = root + "/volume-registry"
	fixtureRegistryCurrent        = fixtureRegistryRole + "/volumes.json"
	fixtureRegistryPending        = fixtureRegistryRole + "/.volumes.pending"
	fixtureRegistryIntent         = fixtureRegistryRole + "/.volumes.intent"
	fixtureRegistryApproval       = "/run/rc0-fixture-registry-confirmation.json"
	fixtureRegistryBaseApproval   = "/run/rc0-fixture-registry-base.json"
	fixtureRegistryResumedInode   = root + "/.registry-resumed-inode.fixture"
	fixtureRegistryRetained       = root + "/.volume-registry-retained-1"
	fixtureRegistryRetainedIntent = root + "/.volume-registry-retained-intent-1"
	fixtureRegistryStageBytes     = "{interrupted stage with incomplete data"
	storageSecondUUID             = "22222222-3333-4444-5555-666666666666"
)

var fixtureRegistryVolumes = [2]struct {
	id, uuid, wwn, marker string
}{
	{"boot-data", storageUUID, "naa.500f000000000003", "original registered volume\n"},
	{"second-data", storageSecondUUID, "naa.500f000000000004", "independently added volume\n"},
}

func fixtureRegistryCandidate(count int) ([]byte, error) {
	document := volumeregistry.Document{
		Format: volumeregistry.Format, SchemaVersion: volumeregistry.SchemaVersion,
		Revision: uint64(count), Volumes: make([]shareconfig.Volume, 0, count),
	}
	for _, v := range fixtureRegistryVolumes[:count] {
		document.Volumes = append(document.Volumes, shareconfig.Volume{ID: shareconfig.VolumeID(v.id), FilesystemUUID: shareconfig.FilesystemUUID(v.uuid)})
	}
	return json.Marshal(document)
}

func writeFixtureRegistryStorageApproval(revision int, volumes int) error {
	list := make([]json.RawMessage, 0, volumes)
	for _, v := range fixtureRegistryVolumes[:volumes] {
		mount, err := storageMount("/run/phantowd-data-sources/" + v.id)
		if err != nil || mount.Attributes&unix.STATX_ATTR_MOUNT_ROOT == 0 {
			return errors.New("fixture registry approval requires the already mounted source")
		}
		wwn := sha256.Sum256([]byte("phantowd-vpd-observation-v1\x00wwn\x00" + v.wwn))
		list = append(list, fmt.Appendf(nil, `{"id":%q,"filesystem_uuid":%q,"mount_id":%d,"root_inode":%d,"device_major":%d,"device_minor":%d,"read_only":false,"disks":[{"wwn_sha256":"%x"}],"arrays":[]}`,
			v.id, v.uuid, mount.Mnt_id, mount.Ino, mount.Dev_major, mount.Dev_minor, wwn))
	}
	record, err := json.Marshal(struct {
		Format   string            `json:"format"`
		Revision int               `json:"registry_revision"`
		Volumes  []json.RawMessage `json:"volumes"`
	}{"phantowd-rc0-storage-v1", revision, list})
	if err != nil {
		return err
	}
	return os.WriteFile(storageProof, record, 0600)
}

func checkFixtureRegistryBindings(liveVolumes int) error {
	for i, v := range fixtureRegistryVolumes {
		source, err := storageMount("/run/phantowd-data-sources/" + v.id)
		if err != nil {
			return err
		}
		targetPath := "/srv/phantowd/volumes/" + v.id
		target, err := storageMount(targetPath)
		if err != nil || (target.Attributes&unix.STATX_ATTR_MOUNT_ROOT != 0) != (i < liveVolumes) {
			return errors.New("unexpected service bind during registry rehearsal")
		}
		if i >= liveVolumes {
			continue
		}
		if source.Mnt_id == target.Mnt_id || source.Ino != target.Ino ||
			source.Dev_major != target.Dev_major || source.Dev_minor != target.Dev_minor {
			return errors.New("registry service bind used the wrong source")
		}
		if data, err := os.ReadFile(targetPath + "/registry-fixture-marker"); err != nil || string(data) != v.marker {
			return errors.New("registry service bind did not expose its original data")
		}
	}
	return checkBootRoleLock(fixtureRegistryRole, liveVolumes != 0)
}

func commitFixtureRegistry(ctx context.Context, expected int, candidate []byte) error {
	cmd := exec.CommandContext(ctx, api, "--commit-volume-registry", "--expected-registry-revision="+strconv.Itoa(expected))
	return provision(ctx, cmd, fixtureRegistryRole, candidate)
}

func runFixtureRegistryRecovery(ctx context.Context, mode string, proofs ...string) (result error) {
	state, err := os.Open(root)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, state.Close()) }()
	cmd := exec.CommandContext(ctx, api, mode)
	cmd.ExtraFiles = []*os.File{state}
	for _, path := range proofs {
		proof, err := os.Open(path)
		if err != nil {
			return err
		}
		defer func() { result = errors.Join(result, proof.Close()) }()
		cmd.ExtraFiles = append(cmd.ExtraFiles, proof)
	}
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func reviewFixtureRegistry(ctx context.Context) (_ []byte, result error) {
	state, err := os.Open(root)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, state.Close()) }()
	cmd := exec.CommandContext(ctx, api, "--review-rc0-volume-registry")
	cmd.ExtraFiles = []*os.File{state}
	return cmd.Output()
}

func expectFixtureRegistryReview(ctx context.Context, state string, revision int, stage, intent bool) error {
	got, err := reviewFixtureRegistry(ctx)
	want := fmt.Appendf(nil, `{"schema_version":1,"state":%q,"current_revision":%d,"stage_present":%t,"intent_present":%t}`+"\n",
		state, revision, stage, intent)
	if err != nil {
		return fmt.Errorf("volume registry review for %s: %w", state, err)
	}
	if !bytes.Equal(got, want) {
		return fmt.Errorf("unexpected volume registry review evidence for %s", state)
	}
	return nil
}

func verifyFixtureRetainedRegistry() error {
	stage, err := os.ReadFile(fixtureRegistryRetained)
	if err != nil || string(stage) != fixtureRegistryStageBytes {
		return errors.New("retained registry stage changed")
	}
	intent, err := os.Stat(fixtureRegistryRetainedIntent)
	if err != nil || intent.Mode() != 0600 || intent.Size() != 0 {
		return errors.New("retained registry intent changed")
	}
	return nil
}

func retainFixtureRegistryStage(ctx context.Context, next []byte) error {
	const command = "--retain-rc0-volume-stage"
	current, err := os.Stat(fixtureRegistryCurrent)
	if err != nil {
		return err
	}
	stage, err := os.Stat(fixtureRegistryPending)
	if err != nil {
		return err
	}
	intent, err := os.Stat(fixtureRegistryIntent)
	if err != nil {
		return err
	}
	if err := os.WriteFile(fixtureRegistryApproval, next, 0600); err != nil {
		return err
	}
	if !registryFixtureRefused(ctx, runFixtureRegistryRecovery(ctx, command, fixtureRegistryApproval)) ||
		!registryFixtureRefused(ctx, runFixtureRegistryRecovery(ctx, command, fixtureRegistryCurrent)) {
		return errors.New("registry stage retention accepted staged data or same-file approval")
	}
	approved, err := fixtureRegistryCandidate(1)
	if err != nil {
		return err
	}
	if err := os.WriteFile(fixtureRegistryApproval, approved, 0600); err != nil {
		return err
	}
	if err := runFixtureRegistryRecovery(ctx, command, fixtureRegistryApproval); err != nil {
		return err
	}
	if err := runFixtureRegistryRecovery(ctx, command, fixtureRegistryApproval); err != nil {
		return fmt.Errorf("repeat stage retention: %w", err)
	}
	for path, previous := range map[string]os.FileInfo{
		fixtureRegistryCurrent: current, fixtureRegistryRetained: stage, fixtureRegistryRetainedIntent: intent,
	} {
		observed, err := os.Stat(path)
		if err != nil || !os.SameFile(previous, observed) {
			return errors.New("stage retention replaced an original inode")
		}
	}
	if got, err := os.ReadFile(fixtureRegistryCurrent); err != nil || !bytes.Equal(got, approved) {
		return errors.New("retention changed the approved registry")
	}
	return verifyFixtureRetainedRegistry()
}

func registryFixtureRefused(ctx context.Context, err error) bool {
	var exit *exec.ExitError
	return errors.As(err, &exit) && exit.ExitCode() == 1 && ctx.Err() == nil
}

func resumeFixtureRegistryStage(ctx context.Context, next []byte) error {
	const command = "--resume-rc0-volume-stage"
	base, err := fixtureRegistryCandidate(1)
	if err != nil {
		return err
	}
	if err := os.WriteFile(fixtureRegistryBaseApproval, base, 0600); err != nil {
		return err
	}
	if err := os.WriteFile(fixtureRegistryApproval, next, 0600); err != nil {
		return err
	}
	if err := os.WriteFile(fixtureRegistryPending, next, 0600); err != nil {
		return err
	}
	if !registryFixtureRefused(ctx, runFixtureRegistryRecovery(ctx, command, fixtureRegistryBaseApproval, fixtureRegistryApproval)) {
		return errors.New("registry resume accepted a complete stage without an intent")
	}
	if err := os.WriteFile(fixtureRegistryIntent, nil, 0600); err != nil {
		return err
	}
	var stage unix.Stat_t
	if err := unix.Lstat(fixtureRegistryPending, &stage); err != nil {
		return err
	}
	for _, pair := range [][2]string{
		{fixtureRegistryCurrent, fixtureRegistryApproval},
		{fixtureRegistryBaseApproval, fixtureRegistryPending},
		{fixtureRegistryBaseApproval, fixtureRegistryBaseApproval},
	} {
		if !registryFixtureRefused(ctx, runFixtureRegistryRecovery(ctx, command, pair[0], pair[1])) {
			return errors.New("registry resume accepted a role alias or the wrong successor")
		}
	}
	if !registryFixtureRefused(ctx, runFixtureRegistryRecovery(ctx, "--confirm-rc0-volume-publication", fixtureRegistryApproval)) {
		return errors.New("registry confirmation accepted a stage before it was published")
	}
	if err := expectFixtureRegistryReview(ctx, "stage-present", 1, true, true); err != nil {
		return err
	}
	for range 2 {
		if err := runFixtureRegistryRecovery(ctx, command, fixtureRegistryBaseApproval, fixtureRegistryApproval); err != nil {
			return err
		}
		var current unix.Stat_t
		if err := unix.Lstat(fixtureRegistryCurrent, &current); err != nil || current.Dev != stage.Dev || current.Ino != stage.Ino {
			return errors.New("resumption changed the approved stage inode")
		}
		if err := expectFixtureRegistryReview(ctx, "intent-present", 2, false, true); err != nil {
			return err
		}
	}
	return os.WriteFile(fixtureRegistryResumedInode, strconv.AppendUint(nil, uint64(stage.Ino), 10), 0600)
}

func rehearseFixtureRegistryPublication(ctx context.Context, credentials []byte, phase string) error {
	if err := os.WriteFile(proof, []byte(policy), 0600); err != nil {
		return err
	}
	next, err := fixtureRegistryCandidate(2)
	if err != nil {
		return err
	}
	publishGrant := func() error {
		return publishInitGrant(ctx, proof, func(plan *bootPlan) {
			plan.PolicySHA256 = fmt.Sprintf("%x", sha256.Sum256([]byte(policy)))
		})
	}
	publish := func(revision, volumes int) error {
		if err := writeFixtureRegistryStorageApproval(revision, volumes); err != nil {
			return err
		}
		return publishGrant()
	}
	start := func(live int) error {
		if err := runInitHook(ctx, "start"); err != nil {
			return err
		}
		if _, err := observeHTTPSAtRevision(ctx, credentials, 1, func(client *http.Client) error {
			return checkFixtureVolumeCapacities(ctx, client, live)
		}); err != nil {
			return err
		}
		return checkFixtureRegistryBindings(live)
	}
	stop := func() error {
		if err := runInitHook(ctx, "stop"); err != nil {
			return err
		}
		return errors.Join(checkFixtureRegistryBindings(0), runtimeAbsent(), withdrawInitGrant(ctx))
	}
	if phase == "registry-seed" {
		if err := seed(ctx, credentials, policy, false); err != nil {
			return err
		}
		for _, v := range fixtureRegistryVolumes {
			if err := os.WriteFile("/run/phantowd-data-sources/"+v.id+"/registry-fixture-marker", []byte(v.marker), 0600); err != nil {
				return err
			}
		}
		if err := publish(1, 1); err != nil {
			return err
		}
		if err := start(1); err != nil {
			return err
		}
		if !registryFixtureRefused(ctx, commitFixtureRegistry(ctx, 1, next)) {
			return errors.New("registry writer overlapped the live storage reader")
		}
		if got, err := reviewFixtureRegistry(ctx); len(got) != 0 || !registryFixtureRefused(ctx, err) {
			return errors.New("volume registry review ran while the boot grant was active")
		}
		if err := stop(); err != nil {
			return err
		}
		if err := os.WriteFile(fixtureRegistryPending, []byte(fixtureRegistryStageBytes), 0600); err != nil {
			return err
		}
		if err := os.WriteFile(fixtureRegistryIntent, nil, 0600); err != nil {
			return err
		}
		if err := expectFixtureRegistryReview(ctx, "stage-present", 1, true, true); err != nil {
			return err
		}
		if !registryFixtureRefused(ctx, publish(1, 1)) || !registryFixtureRefused(ctx, commitFixtureRegistry(ctx, 1, next)) {
			return errors.New("boot or writer ignored a staged registry transaction")
		}
		if staged, err := os.ReadFile(fixtureRegistryPending); err != nil || string(staged) != fixtureRegistryStageBytes {
			return errors.New("pending registry evidence changed after refusal")
		}
		if err := retainFixtureRegistryStage(ctx, next); err != nil {
			return err
		}
		if err := expectFixtureRegistryReview(ctx, "current-observed", 1, false, false); err != nil {
			return err
		}
		if err := publish(1, 1); err != nil {
			return err
		}
		if err := start(1); err != nil {
			return err
		}
		if err := stop(); err != nil {
			return err
		}
		if err := resumeFixtureRegistryStage(ctx, next); err != nil {
			return err
		}
		if err := syncFixtureFilesystems(root); err != nil {
			return err
		}
		fmt.Println("PHANTOWD_RC0_REGISTRY_SEED original=bound second=unclaimed live_commit=refused live_review=refused stage_review=verified pending=retained stage_and_intent=preserved base_boot=verified append=resumed inode=retained absent_intent=refused alias=refused retry=verified intent=retained revision=2")
		return nil
	}
	if err := verifyFixtureRetainedRegistry(); err != nil {
		return err
	}
	if err := expectFixtureRegistryReview(ctx, "intent-present", 2, false, true); err != nil {
		return err
	}
	original, err := os.Stat(fixtureRegistryCurrent)
	if err != nil {
		return err
	}
	inode, err := os.ReadFile(fixtureRegistryResumedInode)
	var published unix.Stat_t
	if err != nil || unix.Lstat(fixtureRegistryCurrent, &published) != nil ||
		string(inode) != strconv.FormatUint(uint64(published.Ino), 10) {
		return errors.New("registry reopen lost the originally staged inode")
	}
	if err := os.WriteFile(fixtureRegistryApproval, next, 0600); err != nil {
		return err
	}
	if !registryFixtureRefused(ctx, publish(2, 2)) ||
		!registryFixtureRefused(ctx, runFixtureRegistryRecovery(ctx, "--confirm-rc0-volume-publication", fixtureRegistryCurrent)) ||
		!registryFixtureRefused(ctx, runFixtureRegistryRecovery(ctx, "--retain-rc0-volume-stage", fixtureRegistryApproval)) {
		return errors.New("boot or same-file proof bypassed registry publication review")
	}
	if err := runFixtureRegistryRecovery(ctx, "--confirm-rc0-volume-publication", fixtureRegistryApproval); err != nil {
		return err
	}
	if err := expectFixtureRegistryReview(ctx, "current-observed", 2, false, false); err != nil {
		return err
	}
	after, err := os.Stat(fixtureRegistryCurrent)
	if err != nil || !os.SameFile(original, after) {
		return errors.New("confirmation replaced the published registry instead of retiring the marker")
	}
	if !registryFixtureRefused(ctx, publish(1, 1)) ||
		!registryFixtureRefused(ctx, publish(2, 1)) {
		return errors.New("registry publisher accepted stale or incomplete approval")
	}
	if err := writeFixtureRegistryStorageApproval(2, 2); err != nil {
		return err
	}
	approval, err := os.ReadFile(storageProof)
	if err != nil {
		return err
	}
	otherUUID := []byte("77777777-3333-4444-5555-666666666666")
	mismatch := bytes.Replace(approval, []byte(storageSecondUUID), otherUUID, 1)
	if err := os.WriteFile(storageProof, mismatch, 0600); err != nil {
		return err
	}
	if !registryFixtureRefused(ctx, publishGrant()) {
		return errors.New("registry publisher accepted a different UUID for the same ID")
	}
	if err := publish(2, 2); err != nil {
		return err
	}
	if err := start(2); err != nil {
		return err
	}
	if err := stop(); err != nil {
		return err
	}
	fmt.Println("PHANTOWD_RC0_REGISTRY_REOPEN retained_evidence=verified intent_review=verified interrupted_boot=refused same_file=refused stale_grant=refused incomplete_grant=refused wrong_uuid=refused publication=confirmed stage_inode=retained original=bound second=bound data=verified https=verified revision=2")
	return nil
}

func checkFixtureVolumeCapacities(ctx context.Context, client *http.Client, live int) error {
	body, err := fixtureManagementRequest(ctx, client, http.MethodGet, "/api/v1/nas-services/volume-capacity", nil, "", http.StatusOK)
	if err != nil {
		return err
	}
	var report struct {
		SchemaVersion int    `json:"schema_version"`
		Scope         string `json:"scope"`
		Volumes       []struct {
			ID             string `json:"volume_id"`
			State          string `json:"state"`
			AvailableBytes uint64 `json:"available_bytes,string"`
			FreeInodes     uint64 `json:"free_inodes,string"`
			TotalBytes     uint64 `json:"total_bytes,string"`
			UsedBytes      uint64 `json:"used_bytes,string"`
		} `json:"volumes"`
	}
	decode := json.NewDecoder(bytes.NewReader(body))
	decode.DisallowUnknownFields()
	if decode.Decode(&report) != nil || report.SchemaVersion != 1 || report.Scope != "admitted-data-volumes" ||
		len(report.Volumes) != live {
		return errors.New("volume capacity report differs from the admitted roster")
	}
	for i, row := range report.Volumes {
		id := fixtureRegistryVolumes[i].id
		var fs unix.Statfs_t
		if err := unix.Statfs("/run/phantowd-data-sources/"+id, &fs); err != nil {
			return err
		}
		size := fs.Frsize
		if size == 0 {
			size = fs.Bsize
		}
		if row.ID != id || row.State != "space_available" || size <= 0 ||
			row.AvailableBytes != fs.Bavail*uint64(size) || row.FreeInodes != fs.Ffree ||
			row.TotalBytes != fs.Blocks*uint64(size) || row.UsedBytes != (fs.Blocks-fs.Bfree)*uint64(size) {
			return fmt.Errorf("capacity differs from the admitted ext4 volume %q", id)
		}
	}
	fmt.Printf("PHANTOWD_RC0_DATA_VOLUME_CAPACITY admitted=%d ext4=matched https=authenticated\n", live)
	return nil
}
