// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	root          = initialStateParent + "/rc0-state"
	proof         = "/run/rc0-confirmed-policy.json"
	launch        = "/run/rc0-boot-v1.json"
	bootDir       = "/run/phantowd-boot"
	control       = "/run/phantowd-boot-control"
	initHook      = "/etc/init.d/S51phantowd-management"
	address       = "127.0.0.1:18443"
	origin        = "https://" + address
	install       = "c71c2ba76bd04d29816335c13c31a380"
	api           = "/usr/bin/phantowd-api"
	tlsProof      = "/mnt/.rc0-fixture-tls-confirmation"
	tlsRole       = root + "/management-tls.pem"
	identityRole  = root + "/service-identities"
	sambaRole     = root + "/samba-state"
	storageProof  = "/run/rc0-fixture-storage.json"
	storageSource = "/run/phantowd-data-sources/boot-data"
	storageTarget = "/srv/phantowd/volumes/boot-data"
	storageUUID   = "11111111-2222-3333-4444-555555555555"
	policy        = `{"format":"phantowd-nas-service-config","schema_version":1,"revision":1,"file_services":{"format":"phantowd-file-service-config","schema_version":1,"revision":1,"shares":{"format":"phantowd-share-config","schema_version":1,"revision":1,"volumes":[],"users":[],"shares":[]},"nfs":{"format":"phantowd-nfs-policy","schema_version":1,"revision":1,"volume_revision":1,"exports":[]}},"iscsi":{"format":"phantowd-iscsi-policy","schema_version":1,"revision":1,"volume_revision":1,"backings":[],"targets":[]}}`
)

type bootPlan struct {
	Format                     string `json:"format"`
	Installation               string `json:"installation_id"`
	Address                    string `json:"listen_address"`
	Origin                     string `json:"origin"`
	StateMountID               uint64 `json:"state_mount_id"`
	StateRootInode             uint64 `json:"state_root_inode"`
	PolicySHA256               string `json:"policy_sha256"`
	TLSLeafSHA256              string `json:"tls_leaf_sha256"`
	StorageSHA256              string `json:"storage_sha256"`
	NFSRecoverySHA256          string `json:"nfs_recovery_sha256,omitempty"`
	NetworkTrialSlot           string `json:"network_trial_slot,omitempty"`
	NetworkTrialMAC            string `json:"network_trial_mac,omitempty"`
	NetworkTrialProposalSHA256 string `json:"network_trial_proposal_sha256,omitempty"`
}

func fixtureFile(name string) string {
	return filepath.Join(filepath.Dir(os.Args[0]), name)
}

func main() {
	if err := check(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if os.Args[1] == "cooling-hold" || strings.HasPrefix(os.Args[1], "file-service-overlap") || os.Args[1] == "maintenance-stop" || os.Args[1] == "boot-publication-recovery" || os.Args[1] == "network-publication-recovery" || strings.HasPrefix(os.Args[1], "admin-console-") || strings.HasPrefix(os.Args[1], "nfs-") || strings.HasPrefix(os.Args[1], "smb-") || strings.HasPrefix(os.Args[1], "iscsi-") || strings.HasPrefix(os.Args[1], "mixed-") || strings.HasPrefix(os.Args[1], "restore-") || strings.HasPrefix(os.Args[1], "registry-") || strings.HasPrefix(os.Args[1], "initial-recovery-") {
		return
	}
	fmt.Printf("PHANTOWD_RC0_SUPERVISOR_READY phase=%s https_login=true tls=local_provisioned policy=confirmed same_file=refused wrong_bytes=refused synthetic_state=true clean_stop=true\n", os.Args[1])
	fmt.Printf("PHANTOWD_RC0_SERVICE_IDENTITIES_READY phase=%s original=true runtime_lock=verified release=verified\n", os.Args[1])
	fmt.Printf("PHANTOWD_RC0_BOOT_STORAGE_READY phase=%s exact_bind=true registry_lock=verified release=verified\n", os.Args[1])
	fmt.Printf("PHANTOWD_RC0_SAMBA_STATE_READY phase=%s original=true runtime_lock=verified release=verified\n", os.Args[1])
}

func check() error {
	if len(os.Args) != 2 {
		return errors.New("guest phase required")
	}
	phase := os.Args[1]
	budget := 45 * time.Second
	if phase == "seed" || phase == "state-media" || phase == "chap-rotation-review" || phase == "maintenance-stop" || phase == "network-publication-recovery" || phase == "admin-console-recovery" || strings.HasPrefix(phase, "initial-recovery-") {
		budget = 60 * time.Second
	}
	if strings.HasPrefix(phase, "smb-") || strings.HasPrefix(phase, "iscsi-") || strings.HasPrefix(phase, "nfs-storage-loss-") || strings.HasPrefix(phase, "mixed-") {
		budget = 180 * time.Second
	}
	if phase == "mixed-samba-disable-server" || phase == "mixed-samba-disable-client" {
		// Leave room for revocation and drain after the mixed transfers on slow emulators.
		budget = 260 * time.Second
	}
	if phase == "nfs-lock-live-client" || phase == "nfs-lock-reclaim-server" || phase == "nfs-lock-boot-recovery-server" || phase == "nfs-lock-boot-recovery-unreachable-server" {
		// These guests keep the lock through the server restart and its NLM grace period.
		budget = 150 * time.Second
	}
	if phase == "nfs-lock-boot-retry-review-server" {
		budget = 100 * time.Second
	}
	if phase == "smb-server" || phase == "smb-client" {
		// Slow ARM emulation can consume the former 420-second budget before
		// the recovery boot has authenticated and drained. Keep the per-request
		// deadlines and allow the complete sequence more time.
		budget = 600 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	switch phase {
	case "smb-client", "smb-legacy-client", "smb-loss-client", "smb-storage-loss-client", "smb-storage-read-only-client",
		"smb-upgrade-seed-client", "smb-upgrade-reopen-client", "smb-upgrade-rollback-client", "smb-upgrade-interrupt-client":
		return smbClient(ctx, phase)
	case "nfs-client", "nfs-storage-loss-client", "nfs-lock-interrupt-client", "nfs-lock-live-client",
		"nfs-archive-seed-client", "nfs-archive-candidate-client", "nfs-archive-interrupt-client", "nfs-archive-fallback-client":
		return nfsClient(ctx, phase)
	case "mixed-client":
		return mixedClient(ctx, mixedNoLoss, false)
	case "mixed-samba-disable-client":
		return mixedClient(ctx, mixedNoLoss, true)
	case "mixed-cooling-loss-client":
		return mixedClient(ctx, mixedCoolingLoss, false)
	case "mixed-storage-read-only-client":
		return mixedClient(ctx, mixedStorageReadOnly, false)
	case "mixed-disk-detach-client":
		return mixedClient(ctx, mixedDiskDetach, false)
	case "iscsi-client", "iscsi-loss-client", "iscsi-storage-loss-client",
		"iscsi-archive-seed-client", "iscsi-archive-candidate-client", "iscsi-archive-fallback-client", "iscsi-archive-interrupt-client":
		return iscsiClient(phase)
	case "maintenance-stop", "boot-publication-recovery", "seed", "verify", "rotated", "cooling-hold", "file-service-overlap", "file-service-overlap-reopen", "state-media", "state-media-read-only", "network-boot-review", "network-publication-recovery", "chap-rotation-review", "admin-console-recovery", "admin-console-reopen", "initial-recovery-stage", "initial-recovery-resume", "restore-seed", "restore-reopen", "restore-recovery", "registry-seed", "registry-reopen", "nfs-server", "smb-server", "smb-legacy-server", "smb-loss-server",
		"nfs-storage-loss-server", "nfs-lock-interrupt-server", "nfs-lock-reopen-server", "nfs-lock-reclaim-server", "nfs-lock-boot-recovery-server", "nfs-lock-boot-preparation-server", "nfs-lock-boot-recovery-unreachable-server", "nfs-lock-boot-promoted-server", "nfs-lock-boot-retry-review-server", "nfs-lock-intent-verify-server", "smb-storage-loss-server", "smb-storage-read-only-server", "iscsi-server", "iscsi-loss-server", "iscsi-storage-loss-server", "mixed-server", "mixed-samba-disable-server", "mixed-cooling-loss-server", "mixed-storage-read-only-server", "mixed-disk-detach-server",
		"smb-upgrade-seed-server", "smb-upgrade-reopen-server", "smb-upgrade-rollback-server", "smb-upgrade-interrupt-server",
		"nfs-archive-seed-server", "nfs-archive-candidate-server", "nfs-archive-interrupt-server", "nfs-archive-fallback-server",
		"iscsi-archive-seed-server", "iscsi-archive-candidate-server", "iscsi-archive-fallback-server", "iscsi-archive-interrupt-server":
	default:
		return errors.New("unknown guest phase")
	}
	secret, err := os.ReadFile(fixtureFile("password"))
	if err != nil {
		return err
	}
	credentials, err := json.Marshal(map[string]string{"username": "rc0-admin", "password": strings.TrimSpace(string(secret))})
	if err != nil {
		return err
	}
	switch phase {
	case "cooling-hold":
		return proveCoolingHold(ctx, credentials)
	case "file-service-overlap":
		return proveFileServiceOverlap(ctx, credentials, secret)
	case "file-service-overlap-reopen":
		return verifySeparatedFileServicesAfterReboot(ctx, credentials)
	case "state-media":
		return proveStateMediaAllocation(ctx, credentials)
	case "state-media-read-only":
		return proveReadOnlyStateMedia(ctx, credentials)
	case "network-boot-review":
		return proveNetworkBootReview(ctx, credentials)
	case "network-publication-recovery":
		return proveNetworkPublicationRecovery(ctx, credentials)
	case "chap-rotation-review":
		return proveCHAPRotationReview(ctx, credentials, secret)
	case "maintenance-stop":
		return proveMaintenanceStop(ctx, credentials)
	case "boot-publication-recovery":
		return proveIncompleteBootPublication(ctx, credentials)
	case "admin-console-recovery":
		return proveAdminConsoleRecovery(ctx, credentials, secret)
	case "admin-console-reopen":
		return reopenAdminConsoleRecovery(ctx, credentials, secret)
	case "initial-recovery-stage":
		return prepareInitialRecovery(ctx, credentials)
	case "initial-recovery-resume":
		return checkInitialRecovery(ctx, credentials)
	case "registry-seed", "registry-reopen":
		return rehearseFixtureRegistryPublication(ctx, credentials, phase)
	}
	if strings.HasPrefix(phase, "nfs-") {
		return nfsServer(ctx, credentials, phase)
	}
	switch phase {
	case "mixed-server":
		return mixedServer(ctx, credentials, bytes.TrimSpace(secret), mixedNoLoss, false)
	case "mixed-samba-disable-server":
		return mixedServer(ctx, credentials, bytes.TrimSpace(secret), mixedNoLoss, true)
	case "mixed-cooling-loss-server":
		return mixedServer(ctx, credentials, bytes.TrimSpace(secret), mixedCoolingLoss, false)
	case "mixed-storage-read-only-server":
		return mixedServer(ctx, credentials, bytes.TrimSpace(secret), mixedStorageReadOnly, false)
	case "mixed-disk-detach-server":
		return mixedServer(ctx, credentials, bytes.TrimSpace(secret), mixedDiskDetach, false)
	}
	if strings.HasPrefix(phase, "restore-") {
		return rehearseNASRestore(ctx, credentials, phase)
	}
	if strings.HasPrefix(phase, "iscsi-") {
		return iscsiServer(ctx, credentials, phase)
	}
	if strings.HasPrefix(phase, "smb-") {
		return smbServer(ctx, credentials, bytes.TrimSpace(secret), phase)
	}
	if phase == "seed" {
		if err := errors.Join(runInitHook(ctx, "start"), runtimeAbsent(), expectInitStatus(ctx, "waiting-for-grant", "")); err != nil {
			return err
		}
		if err := seed(ctx, credentials, managementPolicy, true); err != nil {
			return err
		}
		if os.Getenv("PHANTOWD_RC0_INIT_STATUS_FIXTURE") == "1" {
			if err := seedConsoleUpdateTrial(); err != nil {
				return err
			}
		}
	}
	if err := os.WriteFile(proof, []byte(managementPolicy), 0600); err != nil {
		return err
	}
	if err := prepareStorageApproval(0); err != nil {
		return err
	}
	current := root + "/nas-policy/nas-services.json"
	if raw, err := os.ReadFile(current); err != nil || string(raw) != managementPolicy {
		return errors.New("persistent policy bytes differ before startup")
	}
	if err := expectRefusal(ctx, current, nil); err != nil {
		return err
	}
	if err := os.WriteFile(proof+".wrong", []byte(managementPolicy+"\n"), 0600); err != nil {
		return err
	}
	if err := expectRefusal(ctx, proof+".wrong", nil); err != nil {
		return err
	}
	if phase == "seed" {
		if err := provisionFixtureISCSICredentials(ctx, secret); err != nil {
			return err
		}
		if err := proveIdentityStartupRefusal(ctx); err != nil {
			return err
		}
		if err := proveSambaStateRefusal(ctx); err != nil {
			return err
		}
		if err := proveStorageStartupRefusal(ctx); err != nil {
			return err
		}
		stage := tlsStage
		if err := os.WriteFile(stage, []byte("interrupted TLS fixture"), 0600); err != nil {
			return err
		}
		if err := expectRefusal(ctx, proof, nil); err != nil {
			return err
		}
		if raw, err := os.ReadFile(stage); err != nil || string(raw) != "interrupted TLS fixture" {
			return errors.New("supervisor failed to preserve staged TLS evidence")
		}
		if err := os.Remove(stage); err != nil {
			return err
		}
		for _, change := range []func(*bootPlan){
			func(p *bootPlan) { p.StateMountID++ },
			func(p *bootPlan) { p.StateRootInode++ },
			func(p *bootPlan) { p.PolicySHA256 = strings.Repeat("0", 64) },
			func(p *bootPlan) { p.TLSLeafSHA256 = strings.Repeat("0", 64) },
			func(p *bootPlan) { p.StorageSHA256 = strings.Repeat("0", 64) },
		} {
			if err := expectRefusal(ctx, proof, change); err != nil {
				return err
			}
		}
		fmt.Println("PHANTOWD_RC0_BOOT_HANDOFF wrong_mount=refused wrong_inode=refused wrong_policy=refused wrong_tls=refused")
	}
	switch phase {
	case "verify":
		if err = runtimeAbsent(); err == nil {
			if os.Getenv("PHANTOWD_RC0_ADMIN_PASSWORD_INTERRUPTION") == "1" {
				return interruptAfterAdministratorPasswordChange(ctx, credentials, strings.TrimSpace(string(secret)))
			}
			if os.Getenv("PHANTOWD_RC0_TLS_PENDING") == "1" {
				return stageTLSFixture(ctx, credentials, false)
			}
			if os.Getenv("PHANTOWD_RC0_TLS_INCOMPLETE") == "1" {
				return stageTLSFixture(ctx, credentials, true)
			}
			err = renewCertificate(ctx, credentials)
		}
	case "rotated":
		if passwordMode := os.Getenv("PHANTOWD_RC0_ADMIN_PASSWORD_INTERRUPTION"); passwordMode != "" {
			err = reopenAfterAdministratorPasswordChange(ctx, credentials, strings.TrimSpace(string(secret)), passwordMode == "rollback")
			break
		}
		if os.Getenv("PHANTOWD_RC0_TLS_PENDING") == "1" {
			if err := resumeTLSFixture(ctx); err != nil {
				return err
			}
		}
		if os.Getenv("PHANTOWD_RC0_TLS_INCOMPLETE") == "1" {
			if err := retainTLSFixture(ctx); err != nil {
				return err
			}
		}
		err = serveFromInit(ctx, credentials)
	default:
		if err = serve(ctx, phase, credentials, nil); err == nil {
			err = proveInterruptedInitLifetime(ctx)
		}
	}
	if err != nil {
		return err
	}
	if raw, err := os.ReadFile(current); err != nil || string(raw) != managementPolicy {
		return errors.New("persistent policy changed during startup")
	}
	if raw, err := os.ReadFile(root + "/accounts/accounts.json"); err != nil || bytes.Contains(raw, bytes.TrimSpace(secret)) {
		return errors.New("credential absent or held plaintext")
	}
	ledger, err := os.ReadFile(identityRole + "/registry/service-accounts.json")
	var identities struct {
		Revision uint64            `json:"revision"`
		FirstID  uint32            `json:"first_id"`
		LastID   uint32            `json:"last_id"`
		Accounts []json.RawMessage `json:"accounts"`
	}
	if err != nil || json.Unmarshal(ledger, &identities) != nil || identities.Revision != 1 ||
		identities.FirstID != 23000 || identities.LastID != 23010 ||
		identities.Accounts == nil || len(identities.Accounts) != 0 {
		return errors.New("original service identities changed across supervision")
	}
	return verifyFixtureISCSICredentials(ctx, secret, phase)
}

func seed(ctx context.Context, credentials []byte, confirmedPolicy string, exerciseManagementRefusals bool) error {
	if err := seedManagementState(ctx, credentials, confirmedPolicy, exerciseManagementRefusals); err != nil {
		return err
	}
	if err := provisionServiceIdentityRange(ctx, `{"first_id":23010,"last_id":23000}`); err == nil || ctx.Err() != nil {
		return errors.New("identity provisioning accepted an invalid range")
	}
	if _, err := os.Lstat(identityRole); !os.IsNotExist(err) {
		return errors.New("invalid allocation published an identity role")
	}
	if err := provisionServiceIdentityRange(ctx, `{"first_id":23000,"last_id":23010}`); err != nil {
		return fmt.Errorf("service identity preparation: %w", err)
	}
	prepareSamba := provisionSambaState
	if os.Getenv("PHANTOWD_RC0_SAMBA_STATE_RECOVERY") == "1" {
		prepareSamba = proveSambaStateRecovery
	}
	if err := prepareSamba(ctx); err != nil {
		return fmt.Errorf("Samba state preparation: %w", err)
	}
	registry := root + "/volume-registry"
	if err := os.Mkdir(registry, 0700); err != nil {
		return err
	}
	commit := exec.CommandContext(ctx, api, "--commit-volume-registry", "--expected-registry-revision=0")
	data := fmt.Appendf(nil, `{"format":"phantowd-volume-registry","schema_version":1,"revision":1,"volumes":[{"id":"boot-data","filesystem_uuid":%q}]}`, storageUUID)
	if err := provision(ctx, commit, registry, data); err != nil {
		return err
	}
	return nil
}

func seedManagementState(ctx context.Context, credentials []byte, confirmedPolicy string, exerciseRefusals bool) error {
	const policyInput = "/run/rc0-fixture-initial-policy.json"
	const tlsInput = "/run/rc0-fixture-initial-tls.pem"
	if err := os.Chmod(initialStateParent, 0700); err != nil {
		return err
	}
	pair, err := generateCertificate()
	if err != nil {
		return err
	}
	defer clear(pair)
	if err := os.WriteFile(policyInput, []byte(confirmedPolicy), 0600); err != nil {
		return err
	}
	if err := os.WriteFile(tlsInput, pair, 0600); err != nil {
		return err
	}
	defer os.Remove(tlsInput)
	installState := func(publicOrigin, policyFile string, admin []byte) error {
		return invokeInitialState(ctx, "--provision-rc0-state", publicOrigin, policyFile, tlsInput, admin, false)
	}
	if !exerciseRefusals {
		return installState(origin, policyInput, credentials)
	}
	refused := func(publicOrigin, policyFile string, admin []byte) bool {
		var exit *exec.ExitError
		return errors.As(installState(publicOrigin, policyFile, admin), &exit) && ctx.Err() == nil
	}
	if !refused("https://localhost:18443", policyInput, credentials) ||
		!refused(origin, tlsInput, credentials) || !refused(origin, policyInput, []byte(`{}`)) {
		return errors.New("RC0 provisioning accepted invalid TLS, policy or administrator input")
	}
	lockedParent, err := os.Open(initialStateParent)
	if err != nil {
		return err
	}
	if err := unix.Flock(int(lockedParent.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return errors.Join(err, lockedParent.Close())
	}
	excluded := refused(origin, policyInput, credentials)
	if err := lockedParent.Close(); err != nil || !excluded {
		return errors.New("RC0 provisioning did not honor parent exclusion")
	}
	for _, path := range []string{initialStateStage, root} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			return errors.New("invalid provisioning input created state")
		}
	}
	if err := os.Mkdir(initialStateStage, 0700); err != nil {
		return err
	}
	if !refused(origin, policyInput, credentials) {
		return errors.New("RC0 provisioning accepted interrupted staging")
	}
	if err := os.Remove(initialStateStage); err != nil {
		return errors.New("provisioner failed to retain interrupted staging")
	}
	if err := installState(origin, policyInput, credentials); err != nil {
		return fmt.Errorf("provision RC0 state: %w", err)
	}
	if _, err := os.Lstat(initialStateStage); !os.IsNotExist(err) {
		return errors.New("initialized RC0 state retained provisioning staging")
	}
	account := root + "/accounts/accounts.json"
	before, err := os.ReadFile(account)
	if err != nil || !refused(origin, policyInput, credentials) {
		return errors.New("RC0 provisioning did not preserve enrolled state")
	}
	after, err := os.ReadFile(account)
	if err != nil || !bytes.Equal(before, after) {
		return errors.New("repeat provisioning changed the administrator credentials")
	}
	if info, err := os.Stat(tlsRole); err != nil || info.Mode() != 0600 {
		return errors.New("TLS identity lacks private mode")
	}
	if raw, err := os.ReadFile(tlsRole); err != nil || !bytes.Equal(raw, pair) {
		return errors.New("published TLS identity differs")
	}
	fmt.Println("PHANTOWD_RC0_STATE_PROVISION input_refusal=clean concurrent=refused orphan_stage=retained state=published replay=refused roles=admin,policy,tls")
	return nil
}

func prepareStorageApproval(ingressIndex int) error {
	return prepareNetworkStorageApproval("nfs", ingressIndex)
}

func prepareNetworkStorageApproval(protocol string, ingressIndex int) error {
	return prepareStorageApprovalWithEndpoints(ingressIndex, protocol)
}

func prepareStorageApprovalWithEndpoints(ingressIndex int, protocols ...string) error {
	return prepareStorageApprovalAtRevision(ingressIndex, 1, protocols...)
}

func prepareStorageApprovalAtRevision(ingressIndex int, chapRevision uint64, protocols ...string) error {
	observed, err := storageMount(storageSource)
	if err != nil || observed.Attributes&unix.STATX_ATTR_MOUNT_ROOT == 0 {
		return errors.Join(errors.New("fixture storage source is not mounted"), err)
	}
	// This is independently fixed by the host fixture disk declaration.
	wwn := sha256.Sum256([]byte("phantowd-vpd-observation-v1\x00wwn\x00naa.500f000000000003"))
	data := fmt.Appendf(nil, `{"format":"phantowd-rc0-storage-v1","registry_revision":1,"volumes":[{"id":"boot-data","filesystem_uuid":%q,"mount_id":%d,"root_inode":%d,"device_major":%d,"device_minor":%d,"read_only":false,"disks":[{"wwn_sha256":"%x"}],"arrays":[]}]`,
		storageUUID, observed.Mnt_id, observed.Ino, observed.Dev_major, observed.Dev_minor, wwn)
	if ingressIndex > 0 {
		for _, protocol := range protocols {
			if protocol == "iscsi" {
				data = fmt.Appendf(data, `,"iscsi":{"address":%q,"ingress_index":%d,"target_id":%q,"credential_revision":%d,"initiator_addresses":[%q]}`,
					rc0NFSServer, ingressIndex, fixtureTarget, chapRevision, rc0NFSAllowed)
			} else {
				data = fmt.Appendf(data, `,%q:{"address":%q,"ingress_index":%d}`, protocol, rc0NFSServer, ingressIndex)
			}
		}
	}
	return os.WriteFile(storageProof, append(data, '}'), 0600)
}

func storageMount(path string) (unix.Statx_t, error) {
	const mask = unix.STATX_INO | unix.STATX_MNT_ID_UNIQUE
	var stat unix.Statx_t
	if err := unix.Statx(unix.AT_FDCWD, path, unix.AT_SYMLINK_NOFOLLOW, mask, &stat); err != nil {
		return stat, err
	}
	if stat.Mask&mask != mask || stat.Attributes_mask&unix.STATX_ATTR_MOUNT_ROOT == 0 {
		return stat, errors.New("fixture storage mount identity unavailable")
	}
	return stat, nil
}

func checkBootStorage(live bool) error {
	source, sourceErr := storageMount(storageSource)
	target, targetErr := storageMount(storageTarget)
	if err := errors.Join(sourceErr, targetErr); err != nil {
		return err
	}
	if mounted := target.Attributes&unix.STATX_ATTR_MOUNT_ROOT != 0; mounted != live {
		return errors.New("storage target did not match boot lifetime")
	}
	if live && (source.Mnt_id == target.Mnt_id || source.Ino != target.Ino ||
		source.Dev_major != target.Dev_major || source.Dev_minor != target.Dev_minor) {
		return errors.New("service storage did not bind the exact approved volume")
	}
	return checkBootRoleLock(root+"/volume-registry", live)
}

func proveStorageStartupRefusal(ctx context.Context) error {
	original, err := os.ReadFile(storageProof)
	if err != nil {
		return err
	}
	stale := bytes.Replace(original, []byte(`"registry_revision":1`), []byte(`"registry_revision":2`), 1)
	if bytes.Equal(original, stale) {
		return errors.New("fixture storage revision was not present")
	}
	if err := os.WriteFile(storageProof, stale, 0600); err != nil {
		return err
	}
	refusal := expectRefusal(ctx, proof, nil)
	return errors.Join(refusal, checkBootStorage(false), os.WriteFile(storageProof, original, 0600))
}

func provisionServiceIdentityRange(ctx context.Context, configuration string) error {
	cmd := exec.CommandContext(ctx, api, "--provision-rc0-service-identities")
	return provision(ctx, cmd, root, []byte(configuration))
}

func proveIdentityStartupRefusal(ctx context.Context) error {
	stage := root + "/.service-identities.provisioning"
	if err := os.WriteFile(stage, []byte("interrupted identity fixture"), 0600); err != nil {
		return err
	}
	if err := expectRefusal(ctx, proof, nil); err != nil {
		return err
	}
	if raw, err := os.ReadFile(stage); err != nil || string(raw) != "interrupted identity fixture" {
		return errors.New("supervisor did not preserve staged service identity evidence")
	}
	if err := os.Remove(stage); err != nil {
		return err
	}
	file, err := os.Open(identityRole)
	if err != nil {
		return err
	}
	if err := unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return errors.Join(err, file.Close())
	}
	return errors.Join(expectRefusal(ctx, proof, nil), file.Close())
}

func checkPersistentServiceLocks(held bool) error {
	err := errors.Join(checkBootRoleLock(identityRole, held), checkBootRoleLock(sambaRole, held))
	if _, statErr := os.Lstat(chapRole); os.IsNotExist(statErr) {
		return err
	}
	return errors.Join(err, checkBootRoleLock(chapRole, held))
}

func provisionSambaState(ctx context.Context) error {
	return provision(ctx, exec.CommandContext(ctx, api, "--provision-rc0-samba-state"), root, nil)
}

func proveSambaStateRefusal(ctx context.Context) error {
	var exit *exec.ExitError
	if err := provisionSambaState(ctx); !errors.As(err, &exit) || ctx.Err() != nil {
		return fmt.Errorf("Samba state accepted a second initialization: %w", err)
	}
	stage := root + "/.samba-state.provisioning"
	if err := os.Mkdir(stage, 0700); err != nil {
		return err
	}
	if err := expectRefusal(ctx, proof, nil); err != nil {
		return err
	}
	if info, err := os.Stat(stage); err != nil || info.Mode() != os.ModeDir|0700 {
		return errors.New("startup lost interrupted Samba state evidence")
	}
	if err := os.Remove(stage); err != nil {
		return err
	}
	private := sambaRole + "/private"
	if err := unix.Mount(private, private, "", unix.MS_BIND, ""); err != nil {
		return err
	}
	refused := expectRefusal(ctx, proof, nil)
	unmounted := unix.Unmount(private, 0)
	if err := errors.Join(refused, unmounted); err != nil {
		return err
	}
	fmt.Println("PHANTOWD_RC0_SAMBA_STATE_REFUSAL duplicate=refused interrupted=refused mount_alias=refused")
	return nil
}

func checkBootRoleLock(path string, held bool) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	lockErr := unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	closeErr := file.Close()
	if held && !errors.Is(lockErr, unix.EWOULDBLOCK) || !held && lockErr != nil {
		return errors.Join(errors.New("state role lock did not match supervisor lifetime"), lockErr, closeErr)
	}
	return closeErr
}

func provision(ctx context.Context, cmd *exec.Cmd, directory string, input []byte) error {
	grant, err := os.Open(directory)
	if err != nil {
		return err
	}
	cmd.ExtraFiles = []*os.File{grant}
	cmd.Stdin = bytes.NewReader(input)
	cmd.Stderr = os.Stderr
	return errors.Join(cmd.Run(), grant.Close(), ctx.Err())
}

func generateCertificate() ([]byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	cert := &x509.Certificate{SerialNumber: big.NewInt(12), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	defer clear(keyDER)
	public := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return append(public, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})...), nil
}

func renewCertificate(ctx context.Context, credentials []byte) error {
	pair, err := generateCertificate()
	if err != nil {
		return err
	}
	defer clear(pair)
	reviewAdmin := os.Getenv("PHANTOWD_RC0_ADMIN_REVIEW_FIXTURE") == "1"
	replace := func(expected string) error {
		cmd := exec.CommandContext(ctx, api, "--replace-rc0-tls", "--expected-tls-certificate", expected)
		cmd.Env = []string{"PHANTOWD_PUBLIC_ORIGIN=" + origin}
		return provision(ctx, cmd, root, pair)
	}
	var previous string
	err = serve(ctx, "verify", credentials, func(current string) error {
		previous = current
		if err := replace(current); err == nil || ctx.Err() != nil {
			return errors.New("TLS replacement was not refused while supervision held the state")
		}
		if reviewAdmin {
			if data, err := reviewRC0Administrator(ctx); err == nil || len(data) != 0 || ctx.Err() != nil {
				return errors.New("administrator review accepted live management")
			}
		}
		if os.Getenv("PHANTOWD_RC0_TLS_FULL") == "1" {
			return proveStateMediaHTTPS(ctx, credentials)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if reviewAdmin {
		if err := proveRC0AdministratorReview(ctx, credentials, previous); err != nil {
			return err
		}
	}
	if err := replace(strings.Repeat("0", 64)); err == nil || ctx.Err() != nil {
		return errors.New("TLS replacement accepted an unrelated fingerprint or timed out")
	}
	if os.Getenv("PHANTOWD_RC0_TLS_FULL") == "1" {
		if err := proveTLSFullMedia(ctx, credentials, previous, pair); err != nil {
			return err
		}
	}
	if err := replace(previous); err != nil {
		return fmt.Errorf("TLS replacement: %w", err)
	}
	if info, err := os.Stat(tlsRole); err != nil || info.Mode() != 0600 {
		return errors.New("replacement TLS identity lacks private mode")
	}
	if raw, err := os.ReadFile(tlsRole); err != nil || !bytes.Equal(raw, pair) {
		return errors.New("replacement TLS identity differs")
	}
	if err := replace(previous); err == nil || ctx.Err() != nil {
		return errors.New("stale TLS replacement was not refused")
	}
	fmt.Println("PHANTOWD_RC0_TLS_ROTATION live=refused wrong_fingerprint=refused stale=refused replacement=published")
	fingerprint, err := fixtureCertificateFingerprint(pair)
	if err != nil {
		return err
	}
	if err := os.WriteFile(tlsProof, []byte(fingerprint), 0600); err != nil {
		return err
	}
	if os.Getenv("PHANTOWD_RC0_TLS_INTERRUPTION") == "1" {
		return serve(ctx, "replacement", credentials, func(liveFingerprint string) error {
			if liveFingerprint != fingerprint {
				return errors.New("live HTTPS has a different replacement certificate")
			}
			state, err := os.Open(root)
			if err != nil {
				return err
			}
			if err := errors.Join(unix.Syncfs(int(state.Fd())), state.Close()); err != nil {
				return fmt.Errorf("sync management state before interruption: %w", err)
			}
			fmt.Printf("PHANTOWD_RC0_TLS_CERTIFICATE phase=replacement sha256=%s\n", liveFingerprint)
			fmt.Println("PHANTOWD_RC0_TLS_INTERRUPT_READY replacement=authenticated synced=true supervisor=live")
			<-ctx.Done()
			return ctx.Err()
		})
	}
	return serve(ctx, "replacement", credentials, nil)
}

func fixtureCertificateFingerprint(bundle []byte) (string, error) {
	public, _ := pem.Decode(bundle)
	if public == nil || public.Type != "CERTIFICATE" {
		return "", errors.New("fixture certificate unavailable")
	}
	return fmt.Sprintf("%x", sha256.Sum256(public.Bytes)), nil
}

func command(ctx context.Context, mode, confirmation string, change func(*bootPlan)) (*exec.Cmd, error) {
	state, err := os.Open(root)
	if err != nil {
		return nil, err
	}
	plan, err := prepareBootPlan(state, launch, change)
	if err != nil {
		return nil, errors.Join(err, state.Close())
	}
	grant, err := os.Open(confirmation)
	if err != nil {
		return nil, errors.Join(err, state.Close(), plan.Close())
	}
	storage, err := os.Open(storageProof)
	if err != nil {
		return nil, errors.Join(err, state.Close(), plan.Close(), grant.Close())
	}
	cmd := exec.CommandContext(ctx, api, mode)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "PHANTOWD_LISTEN_ADDR=127.0.0.1:1", "PHANTOWD_PUBLIC_ORIGIN=http://127.0.0.1:1"}
	cmd.ExtraFiles = []*os.File{state, plan, grant, storage}
	return cmd, nil
}

func prepareBootPlan(state *os.File, path string, change func(*bootPlan)) (*os.File, error) {
	const mask = unix.STATX_INO | unix.STATX_MNT_ID_UNIQUE
	var st unix.Statx_t
	if err := unix.Statx(int(state.Fd()), "", unix.AT_EMPTY_PATH, mask, &st); err != nil || st.Mask&mask != mask {
		return nil, errors.New("fixture state identity unavailable")
	}
	identity, err := os.ReadFile(tlsRole)
	if err != nil {
		return nil, err
	}
	defer clear(identity)
	fingerprint, err := fixtureCertificateFingerprint(identity)
	if err != nil {
		return nil, err
	}
	storage, err := os.ReadFile(storageProof)
	if err != nil {
		return nil, err
	}
	plan := bootPlan{
		Format: "phantowd-rc0-boot-v1", Installation: install, Address: address, Origin: origin,
		StateMountID: st.Mnt_id, StateRootInode: st.Ino, PolicySHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(managementPolicy))),
		TLSLeafSHA256: fingerprint,
		StorageSHA256: fmt.Sprintf("%x", sha256.Sum256(storage)),
	}
	if change != nil {
		change(&plan)
	}
	data, err := json.Marshal(plan)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		return nil, err
	}
	return os.Open(path)
}

func closeBootGrants(cmd *exec.Cmd) error {
	var err error
	for _, file := range cmd.ExtraFiles {
		err = errors.Join(err, file.Close())
	}
	return err
}

func expectRefusal(ctx context.Context, confirmation string, change func(*bootPlan)) error {
	cmd, err := command(ctx, "--supervise-rc0-boot", confirmation, change)
	if err != nil {
		return err
	}
	output, err := cmd.CombinedOutput()
	if errors.Join(closeBootGrants(cmd), ctx.Err()) != nil || err == nil || !bytes.Contains(output, []byte("RC0 management startup or shutdown requires review")) {
		return errors.New("unexpected supervisor refusal evidence")
	}
	return runtimeAbsent()
}

func runtimeAbsent() error {
	for _, path := range []string{"/run/phantowd-rc0", control} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			return errors.New("RC0 runtime authority was retained")
		}
	}
	return nil
}

func runInitHook(ctx context.Context, action string) error {
	cmd := exec.CommandContext(ctx, initHook, action)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	return cmd.Run()
}

func expectInitStatus(ctx context.Context, want, reason string) error {
	if os.Getenv("PHANTOWD_RC0_INIT_STATUS_FIXTURE") != "1" {
		return nil
	}
	return checkInitStatus(ctx, want, reason)
}

func checkInitStatus(ctx context.Context, want, reason string) error {
	cmd := exec.CommandContext(ctx, initHook, "status")
	var diagnostic bytes.Buffer
	cmd.Stderr = &diagnostic
	output, err := cmd.Output()
	if err != nil || string(output) != "state="+want+"\n" {
		return fmt.Errorf("init status expected %s, got %q (%v)", want, output, err)
	}
	expected := ""
	if reason != "" {
		expected = "RC0 boot review: reason=" + reason + "\n"
	}
	if diagnostic.String() != expected {
		return fmt.Errorf("init status diagnostic = %q, want %q", diagnostic.String(), expected)
	}
	fmt.Printf("PHANTOWD_RC0_INIT_STATUS state=%s\n", want)
	if reason != "" {
		fmt.Printf("PHANTOWD_RC0_INIT_REVIEW_REASON reason=%s\n", reason)
	}
	return nil
}

func refuseUnprivilegedInitStatus(ctx context.Context) error {
	if os.Getenv("PHANTOWD_RC0_INIT_STATUS_FIXTURE") != "1" {
		return nil
	}
	for _, action := range []string{"status", "state-media"} {
		cmd := exec.CommandContext(ctx, api, "--rc0-boot-service="+action)
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Credential: &syscall.Credential{Uid: 65534, Gid: 65534},
		}
		output, err := cmd.Output()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || ctx.Err() != nil || len(output) != 0 ||
			!bytes.Contains(exit.Stderr, []byte("RC0 boot service requires review")) {
			return fmt.Errorf("unprivileged init %s returned an unexpected result", action)
		}
	}
	fmt.Println("PHANTOWD_RC0_INIT_STATUS unprivileged=refused")
	return nil
}

func serveFromInit(ctx context.Context, credentials []byte) (result error) {
	if err := os.Mkdir(bootDir, 0700); err != nil {
		return err
	}
	slot := bootDir + "/state"
	if err := os.WriteFile(bootDir+"/policy.json", []byte(managementPolicy), 0600); err != nil {
		return err
	}
	if err := rejectSymlinkedInitState(ctx, slot); err != nil {
		return err
	}
	for _, path := range []string{bootDir + "/boot.json", bootDir + "/policy.json", bootDir} {
		if err := os.Remove(path); err != nil {
			return err
		}
	}
	if os.Getenv("PHANTOWD_RC0_INIT_STATUS_FIXTURE") == "1" {
		if err := proveStorageAccessModeAtInit(ctx); err != nil {
			return err
		}
	}
	if err := proveInitPublication(ctx); err != nil {
		return err
	}
	withdrawn := false
	defer func() {
		if !withdrawn {
			result = errors.Join(result, withdrawInitGrant(ctx))
		}
	}()
	if err := errors.Join(expectInitStatus(ctx, "stopped", ""), proveOfflineStateMedia(ctx, slot)); err != nil {
		return err
	}
	if os.Getenv("PHANTOWD_RC0_INIT_STATUS_FIXTURE") == "1" {
		if err := proveBootPolicyDrift(ctx, credentials, false); err != nil {
			return err
		}
		if err := proveStoppedStateReview(ctx); err != nil {
			return err
		}
		if err := proveStoppedStorageMountReview(ctx); err != nil {
			return err
		}
		for _, role := range []string{"policy.json", "storage.json"} {
			if err := proveStateInspectionWithoutBootRole(ctx, role); err != nil {
				return err
			}
		}
	}
	if err := rejectOccupiedInitListener(ctx); err != nil {
		return err
	}
	if err := runInitHook(ctx, "start"); err != nil {
		return fmt.Errorf("init could not start admitted management: %w", err)
	}
	if err := errors.Join(checkPersistentServiceLocks(true), checkBootStorage(true)); err != nil {
		return err
	}
	// Exercise shutdown as soon as startup is acknowledged, before any HTTP I/O.
	if err := errors.Join(runInitHook(ctx, "stop"), runtimeAbsent(), checkPersistentServiceLocks(false), checkBootStorage(false)); err != nil {
		return fmt.Errorf("init could not stop immediately after startup: %w", err)
	}
	if err := runInitHook(ctx, "start"); err != nil {
		return fmt.Errorf("init could not start after a confirmed stop: %w", err)
	}
	stopped := false
	defer func() {
		if !stopped {
			result = errors.Join(result, runInitHook(ctx, "stop"))
		}
	}()
	if err := errors.Join(expectInitStatus(ctx, "ready", ""), refuseUnprivilegedInitStatus(ctx)); err != nil {
		return err
	}
	if os.Getenv("PHANTOWD_RC0_INIT_STATUS_FIXTURE") == "1" {
		if err := proveMissingBootControlRequiresReview(ctx, credentials); err != nil {
			return err
		}
		if err := expectInitStatus(ctx, "ready", ""); err != nil {
			return err
		}
		if err := proveBootPolicyDrift(ctx, credentials, true); err != nil {
			return err
		}
	}
	var exit *exec.ExitError
	if err := runInitHook(ctx, "start"); !errors.As(err, &exit) || ctx.Err() != nil {
		return errors.New("init accepted a duplicate supervisor")
	}
	if err := withdrawInitGrant(ctx); !errors.As(err, &exit) || ctx.Err() != nil {
		return errors.New("withdrawal was accepted while the managed supervisor was live")
	}
	if err := exec.CommandContext(ctx, api, "--rc0-boot-service=stop-nfs-drained").Run(); !errors.As(err, &exit) || ctx.Err() != nil {
		return errors.New("management-only supervisor accepted NFS drain")
	}
	fingerprint, err := observeServiceStatus(ctx, credentials, "", "inactive")
	if err != nil {
		return err
	}
	if err := errors.Join(checkPersistentServiceLocks(true), checkBootStorage(true)); err != nil {
		return err
	}
	if err := runInitHook(ctx, "stop"); err != nil {
		return fmt.Errorf("init could not confirm management shutdown: %w", err)
	}
	stopped = true
	if err := errors.Join(runtimeAbsent(), runInitHook(ctx, "stop"), checkPersistentServiceLocks(false), checkBootStorage(false), expectInitStatus(ctx, "stopped", "")); err != nil {
		return err
	}
	if conn, err := net.DialTimeout("tcp", address, time.Second); err == nil {
		conn.Close()
		return errors.New("management listener remains open after init stop")
	}
	if err := withdrawInitGrant(ctx); err != nil {
		return fmt.Errorf("withdraw after confirmed shutdown: %w", err)
	}
	withdrawn = true
	if err := expectInitStatus(ctx, "waiting-for-grant", ""); err != nil {
		return err
	}
	if os.Getenv("PHANTOWD_RC0_INIT_STATUS_FIXTURE") == "1" {
		if err := expectInitStateMedia(ctx, "unavailable"); err != nil {
			return err
		}
		if err := refuseConsoleUpdateTrial(exec.CommandContext(ctx, initHook, "update-trial")); err != nil {
			return err
		}
		fmt.Println("PHANTOWD_RC0_CONSOLE_STATE_MEDIA stopped=observed full=reported restored=reported wrong_mount=unavailable absent=unavailable")
		fmt.Println("PHANTOWD_RC0_CONSOLE_TRIAL stopped=observed previous_boot=review pair=matched swapped=review missing_journal=review invalid_args=refused intent=retained absent_grant=refused unprivileged=refused")
	}
	if _, err := os.Lstat(bootDir); !os.IsNotExist(err) {
		return errors.New("boot grant remained published after withdrawal")
	}
	if _, err := os.Stat(root + "/accounts/accounts.json"); err != nil {
		return errors.New("withdrawal lost access to the original admitted state")
	}
	fmt.Println("PHANTOWD_RC0_GRANT interrupted=refused self_confirmation=refused wrong_tls=refused duplicate=refused live_withdraw=refused withdraw=confirmed")
	fmt.Println("PHANTOWD_RC0_INIT symlink=refused address_in_use=refused duplicate=refused immediate_stop=confirmed https=verified shutdown=confirmed")
	fmt.Println("PHANTOWD_RC0_NFS_DRAIN management_only=refused https=preserved")
	fmt.Printf("PHANTOWD_RC0_TLS_CERTIFICATE phase=rotated sha256=%s\n", fingerprint)
	return nil
}

func proveStoppedStateReview(ctx context.Context) error {
	pair, err := generateCertificate()
	if err != nil {
		return err
	}
	defer clear(pair)
	retained := tlsRole + ".fixture-original"
	if err := os.Rename(tlsRole, retained); err != nil {
		return err
	}
	if err := func() (result error) {
		defer func() { result = errors.Join(result, os.Rename(retained, tlsRole)) }()
		if err := os.WriteFile(tlsRole, pair, 0600); err != nil {
			return err
		}
		if err := expectInitStatus(ctx, "review-required", "tls-identity-unconfirmed"); err != nil {
			return err
		}
		output, err := exec.CommandContext(ctx, initHook, "start").CombinedOutput()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || ctx.Err() != nil ||
			!bytes.Contains(output, []byte("stage=tls-identity reason=refused")) {
			return fmt.Errorf("init did not report the TLS startup refusal: %q (%v)", output, err)
		}
		if err := runtimeAbsent(); err != nil {
			return err
		}
		if current, err := os.ReadFile(tlsRole); err != nil || !bytes.Equal(current, pair) {
			return errors.New("status changed the unconfirmed TLS identity")
		}
		return nil
	}(); err != nil {
		return err
	}
	if err := expectInitStatus(ctx, "stopped", ""); err != nil {
		return err
	}

	for _, trial := range []struct{ name, reason string }{
		{".management-tls.provisioning", "tls-identity-unconfirmed"},
		{".iscsi-credentials.provisioning", "iscsi-credentials-staging-unconfirmed"},
		{".samba-state.provisioning", "samba-state-unconfirmed"},
		{"volume-registry/.volumes.intent", "storage-registry-unconfirmed"},
	} {
		path := filepath.Join(root, trial.name)
		if err := func() (result error) {
			// A fixed unsafe name suffices to test refusal, without staging any secrets.
			f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
			if err != nil {
				return err
			}
			defer func() { result = errors.Join(result, os.Remove(path)) }()
			before, statErr := f.Stat()
			if err := errors.Join(statErr, f.Close()); err != nil {
				return err
			}
			if err := expectInitStatus(ctx, "review-required", trial.reason); err != nil {
				return err
			}
			if after, err := os.Lstat(path); err != nil || !os.SameFile(before, after) ||
				before.Mode() != after.Mode() || before.Size() != after.Size() {
				return fmt.Errorf("status changed the staged fixture %s", trial.name)
			}
			return runtimeAbsent()
		}(); err != nil {
			return err
		}
		if err := expectInitStatus(ctx, "stopped", ""); err != nil {
			return err
		}
	}
	fmt.Println("PHANTOWD_RC0_STOPPED_STATE_REVIEW tls_changed=review tls_start=refused tls_staged=review chap_staged=review samba_staged=review evidence=retained restored=stopped")
	return nil
}

func proveStorageAccessModeAtInit(ctx context.Context) (result error) {
	original, err := os.ReadFile(storageProof)
	if err != nil {
		return err
	}
	readOnly := bytes.Replace(original, []byte(`"read_only":false`), []byte(`"read_only":true`), 1)
	if bytes.Equal(original, readOnly) {
		return errors.New("fixture storage approval was not writable")
	}
	if err := os.WriteFile(storageProof, readOnly, 0600); err != nil {
		return err
	}
	defer func() { result = errors.Join(result, os.WriteFile(storageProof, original, 0600)) }()
	if err := func() (result error) {
		if err := publishInitGrant(ctx, proof, nil); err != nil {
			return err
		}
		defer func() { result = errors.Join(result, withdrawInitGrant(ctx)) }()
		if err := expectInitStatus(ctx, "review-required", "storage-source-unconfirmed"); err != nil {
			return err
		}
		output, err := exec.CommandContext(ctx, initHook, "start").CombinedOutput()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || ctx.Err() != nil ||
			!bytes.Contains(output, []byte("stage=storage-admission reason=refused")) {
			return fmt.Errorf("init did not report the access mode startup refusal: %q (%v)", output, err)
		}
		return errors.Join(checkBootStorage(false), runtimeAbsent())
	}(); err != nil {
		return err
	}

	fd, err := unix.Open(storageSource, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, unix.Close(fd)) }()
	if err := unix.MountSetattr(fd, "", unix.AT_EMPTY_PATH, &unix.MountAttr{Attr_set: unix.MOUNT_ATTR_RDONLY}); err != nil {
		return err
	}
	defer func() {
		result = errors.Join(result, unix.MountSetattr(fd, "", unix.AT_EMPTY_PATH, &unix.MountAttr{Attr_clr: unix.MOUNT_ATTR_RDONLY}))
	}()
	if err := func() (result error) {
		if err := publishInitGrant(ctx, proof, nil); err != nil {
			return err
		}
		defer func() { result = errors.Join(result, withdrawInitGrant(ctx)) }()
		if err := expectInitStatus(ctx, "stopped", ""); err != nil {
			return err
		}
		if err := runInitHook(ctx, "start"); err != nil {
			return err
		}
		defer func() {
			result = errors.Join(result, runInitHook(ctx, "stop"), checkBootStorage(false), runtimeAbsent())
		}()
		if err := checkBootStorage(true); err != nil {
			return err
		}
		var target unix.Statfs_t
		if unix.Statfs(storageTarget, &target) != nil || target.Flags&unix.ST_RDONLY == 0 {
			return errors.New("service volume was not published read-only")
		}
		return nil
	}(); err != nil {
		return err
	}
	fmt.Println("PHANTOWD_RC0_STORAGE_ACCESS_MODE writable_source=review startup=refused target=unused readonly_source=accepted service_mount=readonly drain=verified")
	return nil
}

func proveStoppedStorageMountReview(ctx context.Context) error {
	for _, trial := range []struct{ path, reason string }{
		{storageSource, "storage-source-unconfirmed"},
		{storageTarget, "storage-target-unconfirmed"},
	} {
		if err := func() (result error) {
			if err := unix.Mount(storageSource, trial.path, "", unix.MS_BIND, ""); err != nil {
				return err
			}
			defer func() { result = errors.Join(result, unix.Unmount(trial.path, 0)) }()
			before, err := storageMount(trial.path)
			if err != nil {
				return err
			}
			if err := expectInitStatus(ctx, "review-required", trial.reason); err != nil {
				return err
			}
			if trial.path == storageSource {
				output, err := exec.CommandContext(ctx, initHook, "start").CombinedOutput()
				var exit *exec.ExitError
				if !errors.As(err, &exit) || ctx.Err() != nil ||
					!bytes.Contains(output, []byte("stage=storage-admission reason=refused")) {
					return fmt.Errorf("init did not report the covered source startup refusal: %q (%v)", output, err)
				}
			}
			after, err := storageMount(trial.path)
			if err != nil || after.Mnt_id != before.Mnt_id || after.Ino != before.Ino ||
				after.Attributes&unix.STATX_ATTR_MOUNT_ROOT == 0 {
				return errors.New("storage review changed the retained fixture mount")
			}
			return runtimeAbsent()
		}(); err != nil {
			return err
		}
		if err := expectInitStatus(ctx, "stopped", ""); err != nil {
			return err
		}
	}
	fmt.Println("PHANTOWD_RC0_STOPPED_STORAGE_REVIEW registry=review source=review source_start=refused target=review mounts=retained restored=stopped")
	return nil
}

func proveMissingBootControlRequiresReview(ctx context.Context, credentials []byte) (result error) {
	const retained = "/run/.rc0-fixture-retained-control"
	if err := os.Rename(control, retained); err != nil {
		return err
	}
	defer func() { result = errors.Join(result, os.Rename(retained, control)) }()
	var exit *exec.ExitError
	for _, action := range []string{"stop", "start", "withdraw"} {
		cmd := exec.CommandContext(ctx, api, "--rc0-boot-service="+action)
		if err := cmd.Run(); !errors.As(err, &exit) || ctx.Err() != nil {
			return fmt.Errorf("init accepted %s with the live runtime and missing control directory", action)
		}
	}
	if err := expectInitStatus(ctx, "review-required", "control-directory-unconfirmed"); err != nil {
		return err
	}
	if err := expectInitStateMedia(ctx, "space_available"); err != nil {
		return err
	}
	if _, err := observeHTTPS(ctx, credentials); err != nil {
		return err
	}
	fmt.Println("PHANTOWD_RC0_CONTROL_MISSING status=review stop=refused start=refused withdraw=refused state_media=available https=authenticated")
	return nil
}

func proveBootPolicyDrift(ctx context.Context, credentials []byte, running bool) (result error) {
	const policy = bootDir + "/policy.json"
	original, err := os.ReadFile(policy)
	if err != nil {
		return err
	}
	changed := append(bytes.Clone(original), '\n')
	defer func() { result = errors.Join(result, os.WriteFile(policy, original, 0600)) }()
	if err := os.WriteFile(policy, changed, 0600); err != nil {
		return err
	}
	if err := errors.Join(expectInitStatus(ctx, "review-required", "policy-confirmation-unavailable"),
		expectInitStateMedia(ctx, "space_available")); err != nil {
		return err
	}
	if running {
		if _, err := observeHTTPS(ctx, credentials); err != nil {
			return err
		}
	} else {
		output, err := exec.CommandContext(ctx, initHook, "start").CombinedOutput()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || ctx.Err() != nil ||
			!bytes.Contains(output, []byte("stage=boot-grant reason=refused")) {
			return fmt.Errorf("init did not refuse changed policy before spawning: %q (%v)", output, err)
		}
		if err := errors.Join(runtimeAbsent(), proveConsoleUpdateTrial(ctx)); err != nil {
			return err
		}
	}
	if retained, err := os.ReadFile(policy); err != nil || !bytes.Equal(retained, changed) {
		return errors.New("init changed the unconfirmed policy evidence")
	}
	if running {
		fmt.Println("PHANTOWD_RC0_BOOT_POLICY_DRIFT phase=ready status=review https=authenticated evidence=retained")
	} else {
		fmt.Println("PHANTOWD_RC0_BOOT_POLICY_DRIFT phase=stopped status=review start=refused state_media=available update_trial=observed evidence=retained")
	}
	return nil
}

func proveStateInspectionWithoutBootRole(ctx context.Context, role string) (result error) {
	path := bootDir + "/" + role
	retained := "/run/.rc0-fixture-retained-" + role
	original, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := os.Rename(path, retained); err != nil {
		return err
	}
	defer func() { result = errors.Join(result, os.Rename(retained, path)) }()
	if err := errors.Join(expectInitStatus(ctx, "review-required", "boot-grant-unconfirmed"),
		expectInitStateMedia(ctx, "space_available"), checkRetainedConsoleTrialIntent(ctx)); err != nil {
		return err
	}
	var exit *exec.ExitError
	if err := exec.CommandContext(ctx, initHook, "start").Run(); !errors.As(err, &exit) || ctx.Err() != nil {
		return errors.New("init started without a required boot role")
	}
	if err := runtimeAbsent(); err != nil {
		return err
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		return errors.New("init replaced an unavailable boot role")
	}
	if observed, err := os.ReadFile(retained); err != nil || !bytes.Equal(observed, original) {
		return errors.New("init changed the retained boot role")
	}
	fmt.Printf("PHANTOWD_RC0_STATE_INSPECTION missing=%s start=refused state_media=available update_trial=observed evidence=retained\n", role)
	return nil
}

func proveInterruptedInitLifetime(ctx context.Context) error {
	if err := publishInitGrant(ctx, proof, nil); err != nil {
		return err
	}
	if err := runInitHook(ctx, "start"); err != nil {
		return err
	}
	if err := terminateInitSupervisor(ctx); err != nil {
		return err
	}
	if err := expectInitStatus(ctx, "review-required", "supervisor-unconfirmed"); err != nil {
		return err
	}
	if info, err := os.Lstat(control); err != nil || info.Mode() != os.ModeDir|0700 {
		return errors.New("interrupted supervisor lost its protected review directory")
	}
	for _, path := range []string{control + "/stop", "/run/phantowd-rc0"} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			return errors.New("interrupted supervisor kept its live service channel")
		}
	}
	if conn, err := net.DialTimeout("tcp", address, time.Second); err == nil {
		conn.Close()
		return errors.New("interrupted supervisor left a live HTTPS listener")
	}
	var exit *exec.ExitError
	for _, action := range []string{"stop", "start"} {
		if err := runInitHook(ctx, action); !errors.As(err, &exit) || ctx.Err() != nil {
			return fmt.Errorf("init accepted %s after an interrupted lifetime", action)
		}
	}
	if err := withdrawInitGrant(ctx); !errors.As(err, &exit) || ctx.Err() != nil {
		return errors.New("withdraw accepted after an interrupted lifetime")
	}
	if _, err := os.Stat(bootDir + "/state/accounts/accounts.json"); err != nil {
		return errors.New("interrupted supervisor lost its published grant")
	}
	fmt.Println("PHANTOWD_RC0_INIT_REVIEW supervisor_exit=unsolicited listener=closed stop=refused start=refused withdraw=refused grant=retained")
	return nil
}

func bootSupervisorPID() (int, error) {
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: control + "/stop", Net: "unix"})
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	var peer *unix.Ucred
	var peerErr error
	if err := raw.Control(func(fd uintptr) {
		peer, peerErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil || peerErr != nil || peer == nil || peer.Pid <= 1 || peer.Uid != 0 {
		return 0, errors.New("cannot identify the original RC0 init supervisor")
	}
	return int(peer.Pid), nil
}

func terminateInitSupervisor(ctx context.Context) error {
	pid, err := bootSupervisorPID()
	if err != nil {
		return err
	}
	pidFD, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return err
	}
	defer unix.Close(pidFD)
	if err := unix.PidfdSendSignal(pidFD, unix.SIGTERM, nil, 0); err != nil {
		return err
	}
	return waitFixtureProcessExit(ctx, pidFD)
}

func waitFixtureProcessExit(ctx context.Context, pidFD int) error {
	exit := []unix.PollFd{{Fd: int32(pidFD), Events: unix.POLLIN}}
	for ctx.Err() == nil {
		if _, err := unix.Poll(exit, 100); err != nil && !errors.Is(err, unix.EINTR) {
			return err
		}
		if exit[0].Revents&unix.POLLIN != 0 {
			return nil
		}
	}
	return ctx.Err()
}

func publishInitGrant(ctx context.Context, confirmation string, change func(*bootPlan)) error {
	return runInitPublication(ctx, "publish", confirmation, change)
}

func runInitPublication(ctx context.Context, action, confirmation string, change func(*bootPlan)) error {
	cmd, err := command(ctx, "--rc0-boot-service="+action, confirmation, change)
	if err != nil {
		return err
	}
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	return errors.Join(cmd.Run(), closeBootGrants(cmd))
}

func withdrawInitGrant(ctx context.Context) error {
	cmd := exec.CommandContext(ctx, api, "--rc0-boot-service=withdraw")
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	return cmd.Run()
}

func publishProvisionedState(ctx context.Context, parent, confirmation, expectedTLS, expectedStorage string) (result error) {
	args := []string{"--publish-rc0-state", "--nas-installation-id", install, "--expected-tls-certificate", expectedTLS}
	paths := []string{parent, confirmation}
	if expectedStorage != "" {
		args = append(args, "--expected-rc0-storage", expectedStorage)
		paths = append(paths, storageProof)
	}
	cmd := exec.CommandContext(ctx, api, args...)
	cmd.Env = []string{"PHANTOWD_LISTEN_ADDR=" + address, "PHANTOWD_PUBLIC_ORIGIN=" + origin}
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	for _, path := range paths {
		file, err := os.Open(path)
		if err != nil {
			return err
		}
		defer func() { result = errors.Join(result, file.Close()) }()
		cmd.ExtraFiles = append(cmd.ExtraFiles, file)
	}
	return cmd.Run()
}

func proveInitPublication(ctx context.Context) error {
	const staged = "/run/.phantowd-boot.staging"
	if err := os.Mkdir(staged, 0700); err != nil {
		return err
	}
	if err := expectInitStatus(ctx, "review-required", "boot-staging-unconfirmed"); err != nil {
		return err
	}
	var exit *exec.ExitError
	if err := runInitHook(ctx, "start"); !errors.As(err, &exit) || ctx.Err() != nil {
		return errors.New("init ignored interrupted boot staging")
	}
	if err := publishInitGrant(ctx, proof, nil); !errors.As(err, &exit) || ctx.Err() != nil {
		return errors.New("publisher ignored interrupted boot staging")
	}
	if err := os.Remove(staged); err != nil {
		return err
	}
	if os.Getenv("PHANTOWD_RC0_INIT_STATUS_FIXTURE") == "1" {
		unexpected, err := os.OpenFile(control, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		if err := errors.Join(unexpected.Close(), expectInitStatus(ctx, "review-required", "control-directory-unconfirmed"), os.Remove(control)); err != nil {
			return err
		}
	}
	current := root + "/nas-policy/nas-services.json"
	if err := publishInitGrant(ctx, current, nil); !errors.As(err, &exit) || ctx.Err() != nil {
		return errors.New("publisher accepted the current policy as its own confirmation")
	}
	if err := publishInitGrant(ctx, proof, func(p *bootPlan) {
		p.TLSLeafSHA256 = strings.Repeat("0", 64)
	}); !errors.As(err, &exit) || ctx.Err() != nil {
		return errors.New("publisher accepted the wrong TLS identity")
	}
	unavailable := storageTarget + ".unavailable"
	if err := os.Rename(storageTarget, unavailable); err != nil {
		return err
	}
	refused := publishInitGrant(ctx, proof, nil)
	if err := os.Rename(unavailable, storageTarget); err != nil {
		return err
	}
	if !errors.As(refused, &exit) || ctx.Err() != nil {
		return errors.New("publisher accepted a missing service target")
	}
	if err := publishInitGrant(ctx, proof, nil); err != nil {
		return fmt.Errorf("publish the admitted state: %w", err)
	}
	if err := proveRefusalToWithdrawMountedStorage(ctx); err != nil {
		return err
	}
	if err := withdrawInitGrant(ctx); err != nil {
		return err
	}
	if os.Getenv("PHANTOWD_RC0_INIT_STATUS_FIXTURE") == "1" {
		if err := proveBootPublicationResume(ctx); err != nil {
			return err
		}
		if err := proveBootWithdrawalResume(ctx); err != nil {
			return err
		}
	}
	return proveProvisionedStatePublication(ctx)
}

func proveBootPublicationResume(ctx context.Context) error {
	const publishing = "/run/.phantowd-boot.publishing"
	const removedPolicy = "/run/.rc0-fixture-staged-policy"
	if err := publishInitGrant(ctx, proof, nil); err != nil {
		return err
	}
	if err := os.Rename(bootDir, publishing); err != nil {
		return err
	}
	if err := expectInitStatus(ctx, "review-required", "boot-staging-unconfirmed"); err != nil {
		return err
	}
	var exit *exec.ExitError
	if err := runInitHook(ctx, "start"); !errors.As(err, &exit) || ctx.Err() != nil {
		return errors.New("init started during a retained publication")
	}
	if err := withdrawInitGrant(ctx); !errors.As(err, &exit) || ctx.Err() != nil {
		return errors.New("withdrawal accepted a staged publication")
	}
	stagedBoot := publishing + "/boot.json"
	original, err := os.ReadFile(stagedBoot)
	if err != nil {
		return err
	}
	stamp, err := os.Stat(stagedBoot)
	if err != nil {
		return err
	}
	policy := publishing + "/policy.json"
	if err := os.Rename(policy, removedPolicy); err != nil {
		return err
	}
	refused := publishInitGrant(ctx, proof, nil)
	if err := os.Rename(removedPolicy, policy); err != nil {
		return err
	}
	if !errors.As(refused, &exit) || ctx.Err() != nil {
		return errors.New("publisher resumed an incomplete boot grant")
	}
	policyBytes, err := os.ReadFile(policy)
	if err != nil {
		return err
	}
	changed := append(bytes.Clone(policyBytes), '\n')
	if err := os.WriteFile(policy, changed, 0600); err != nil {
		return err
	}
	if err := publishInitGrant(ctx, proof, nil); !errors.As(err, &exit) || ctx.Err() != nil {
		return errors.New("publisher resumed with different staged policy bytes")
	}
	if observed, err := os.ReadFile(policy); err != nil || !bytes.Equal(observed, changed) {
		return errors.New("publisher changed the mismatched stage")
	}
	if err := os.WriteFile(policy, policyBytes, 0600); err != nil {
		return err
	}
	if err := publishInitGrant(ctx, proof, nil); err != nil {
		return fmt.Errorf("resume an independently verified boot publication: %w", err)
	}
	currentBoot := bootDir + "/boot.json"
	if current, err := os.Stat(currentBoot); err != nil || !os.SameFile(stamp, current) {
		return errors.New("resumed publication did not preserve the boot record inode")
	}
	if current, err := os.ReadFile(currentBoot); err != nil || !bytes.Equal(original, current) {
		return errors.New("resumed publication did not preserve the bound mount identity")
	}
	if err := expectInitStatus(ctx, "stopped", ""); err != nil {
		return err
	}
	if err := withdrawInitGrant(ctx); err != nil {
		return err
	}
	fmt.Println("PHANTOWD_RC0_PUBLICATION_RESUME incomplete=refused changed=retained complete=resumed clone=original startup=held withdrawal=verified")
	return nil
}

func proveBootWithdrawalResume(ctx context.Context) error {
	const withdrawal = "/run/.phantowd-boot.withdrawing"
	const retired = "/run/.phantowd-boot.retired"
	const account = root + "/accounts/accounts.json"
	original, err := os.ReadFile(account)
	if err != nil {
		return err
	}
	if err := publishInitGrant(ctx, proof, nil); err != nil {
		return err
	}
	pinned, err := os.Open(bootDir + "/state")
	if err != nil {
		return err
	}
	refused := withdrawInitGrant(ctx)
	if err := pinned.Close(); err != nil {
		return err
	}
	var exit *exec.ExitError
	if !errors.As(refused, &exit) || ctx.Err() != nil {
		return errors.New("withdrawal did not preserve the busy boot state clone")
	}
	if err := expectInitStatus(ctx, "review-required", "boot-withdrawal-unconfirmed"); err != nil {
		return err
	}
	if err := runInitHook(ctx, "start"); !errors.As(err, &exit) || ctx.Err() != nil {
		return errors.New("init started during a retained withdrawal")
	}
	if err := publishInitGrant(ctx, proof, nil); !errors.As(err, &exit) || ctx.Err() != nil {
		return errors.New("publisher replaced a retained withdrawal")
	}
	if err := withdrawInitGrant(ctx); err != nil {
		return fmt.Errorf("resume withdrawal after releasing the clone: %w", err)
	}
	if err := shapeDetachedBootWithdrawal(ctx, withdrawal); err != nil {
		return err
	}
	if err := errors.Join(expectInitStatus(ctx, "review-required", "boot-withdrawal-unconfirmed"),
		withdrawInitGrant(ctx)); err != nil {
		return err
	}
	if err := shapeDetachedBootWithdrawal(ctx, withdrawal); err != nil {
		return err
	}
	if err := os.Rename(withdrawal, retired); err != nil {
		return err
	}
	if err := os.Remove(retired + "/policy.json"); err != nil {
		return err
	}
	const unknown = retired + "/unexpected"
	if err := os.WriteFile(unknown, []byte("fixture withdrawal observation"), 0600); err != nil {
		return err
	}
	if err := withdrawInitGrant(ctx); !errors.As(err, &exit) || ctx.Err() != nil {
		return errors.New("withdrawal accepted an unexpected retirement role")
	}
	for _, path := range []string{retired + "/boot.json", retired + "/storage.json", retired + "/state", unknown} {
		if _, err := os.Lstat(path); err != nil {
			return errors.New("withdrawal changed a retained role before inventory approval")
		}
	}
	if err := os.Remove(unknown); err != nil {
		return err
	}
	if err := errors.Join(expectInitStatus(ctx, "review-required", "boot-withdrawal-unconfirmed"),
		withdrawInitGrant(ctx), expectInitStatus(ctx, "waiting-for-grant", "")); err != nil {
		return err
	}
	if observed, err := os.ReadFile(account); err != nil || !bytes.Equal(observed, original) {
		return errors.New("resumed withdrawal changed the original admitted state")
	}
	fmt.Println("PHANTOWD_RC0_WITHDRAWAL_RESUME busy=reviewed attached=resumed detached=resumed partial_cleanup=resumed unknown=preserved original_state=unchanged")
	return nil
}

func shapeDetachedBootWithdrawal(ctx context.Context, withdrawal string) error {
	if err := publishInitGrant(ctx, proof, nil); err != nil {
		return err
	}
	if err := os.Rename(bootDir, withdrawal); err != nil {
		return err
	}
	return unix.Unmount(withdrawal+"/state", 0)
}

func proveRefusalToWithdrawMountedStorage(ctx context.Context) error {
	var exit *exec.ExitError
	if err := unix.Mount(storageSource, storageTarget, "", unix.MS_BIND, ""); err != nil {
		return err
	}
	refused := withdrawInitGrant(ctx)
	if err := unix.Unmount(storageTarget, 0); err != nil {
		return err
	}
	if !errors.As(refused, &exit) || ctx.Err() != nil {
		return errors.New("publisher withdrew a storage grant while a service mount remained")
	}
	return nil
}

func proveProvisionedStatePublication(ctx context.Context) error {
	const parent = "/mnt"
	const staged = parent + "/.rc0-state.provisioning"
	const accountStage = root + "/accounts/.accounts.pending"
	const other = parent + "/alternate"
	fingerprint, err := os.ReadFile(tlsProof)
	if err != nil {
		return err
	}
	storage, err := os.ReadFile(storageProof)
	if err != nil {
		return err
	}
	confirmedStorage := fmt.Sprintf("%x", sha256.Sum256(storage))
	confirmedTLS := string(fingerprint)
	refused := func(medium, policyFile, leaf, storageSHA256 string) bool {
		var exit *exec.ExitError
		return errors.As(publishProvisionedState(ctx, medium, policyFile, leaf, storageSHA256), &exit) && ctx.Err() == nil
	}
	wrong := strings.Repeat("0", 64)
	if !refused(parent, proof+".wrong", confirmedTLS, confirmedStorage) ||
		!refused(parent, proof, wrong, confirmedStorage) ||
		!refused(parent, root+"/nas-policy/nas-services.json", confirmedTLS, confirmedStorage) ||
		!refused(parent, proof, confirmedTLS, wrong) {
		return errors.New("provisioned publisher accepted stale policy, self-confirmation, wrong TLS or wrong storage hash")
	}
	if err := os.Mkdir(other, 0700); err != nil {
		return err
	}
	if !refused(other, proof, confirmedTLS, confirmedStorage) {
		return errors.New("provisioned publisher accepted missing state")
	}
	if err := os.Symlink(root, other+"/rc0-state"); err != nil {
		return err
	}
	if !refused(other, proof, confirmedTLS, confirmedStorage) {
		return errors.New("provisioned publisher followed a state symlink")
	}
	if err := errors.Join(os.Remove(other+"/rc0-state"), os.Remove(other)); err != nil {
		return err
	}
	if err := os.Mkdir(staged, 0700); err != nil {
		return err
	}
	if !refused(parent, proof, confirmedTLS, confirmedStorage) {
		return errors.New("provisioned publisher ignored interrupted provisioning")
	}
	if err := os.Remove(staged); err != nil {
		return err
	}
	if err := os.WriteFile(accountStage, []byte("interrupted fixture"), 0600); err != nil {
		return err
	}
	if !refused(parent, proof, confirmedTLS, confirmedStorage) {
		return errors.New("provisioned publisher ignored interrupted administrator state")
	}
	if err := os.Remove(accountStage); err != nil {
		return err
	}
	for _, path := range []string{bootDir, "/run/.phantowd-boot.staging"} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			return errors.New("refused provisioned state left a boot grant or staging")
		}
	}
	if err := publishProvisionedState(ctx, parent, proof, confirmedTLS, confirmedStorage); err != nil {
		return fmt.Errorf("publish the provisioned state: %w", err)
	}
	if !refused(parent, proof, confirmedTLS, confirmedStorage) {
		return errors.New("provisioned publisher accepted a second grant")
	}
	fmt.Println("PHANTOWD_RC0_STATE_PUBLICATION absent=refused symlink=refused staging=refused credentials_pending=refused stale_policy=refused independent_tls=verified storage_hash=verified grant=published")
	return nil
}

func stageInitBootRecord(slot string) error {
	state, err := os.Open(slot)
	if err != nil {
		return err
	}
	plan, err := prepareBootPlan(state, bootDir+"/boot.json", nil)
	if err != nil {
		return errors.Join(err, state.Close())
	}
	return errors.Join(state.Close(), plan.Close())
}

func rejectSymlinkedInitState(ctx context.Context, slot string) (result error) {
	target := bootDir + "/admitted"
	if err := os.Mkdir(target, 0700); err != nil {
		return err
	}
	if err := unix.Mount(root, target, "", unix.MS_BIND, ""); err != nil {
		return err
	}
	defer func() { result = errors.Join(result, unix.Unmount(target, 0), os.Remove(target)) }()
	if err := stageInitBootRecord(target); err != nil {
		return err
	}
	if err := os.Symlink("admitted", slot); err != nil {
		return err
	}
	defer func() { result = errors.Join(result, os.Remove(slot)) }()
	if err := expectInitStatus(ctx, "review-required", "boot-grant-unconfirmed"); err != nil {
		return err
	}
	var exit *exec.ExitError
	if err := runInitHook(ctx, "start"); !errors.As(err, &exit) || ctx.Err() != nil {
		return errors.Join(errors.New("init accepted a symlinked state role"), runInitHook(ctx, "stop"))
	}
	return runtimeAbsent()
}

func rejectOccupiedInitListener(ctx context.Context) (result error) {
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, listener.Close()) }()
	output, err := exec.CommandContext(ctx, initHook, "start").CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || ctx.Err() != nil {
		return errors.Join(errors.New("init accepted an occupied HTTPS listener"), runInitHook(ctx, "stop"))
	}
	if !bytes.Contains(output, []byte("RC0 boot service requires review (stage=readiness reason=closed)")) {
		return errors.New("occupied listener refusal lacks the closed readiness diagnostic")
	}
	if err := runtimeAbsent(); err != nil {
		return err
	}
	fmt.Println("PHANTOWD_RC0_STARTUP_DIAGNOSTIC stage=readiness reason=closed")
	return nil
}

func serve(ctx context.Context, phase string, credentials []byte, during func(string) error) error {
	cmd, err := command(ctx, "--supervise-rc0-boot", proof, nil)
	if err != nil {
		return err
	}
	cmd.Stderr = os.Stderr
	startErr := cmd.Start()
	closeErr := closeBootGrants(cmd)
	if startErr != nil {
		return errors.Join(startErr, closeErr)
	}
	joined := false
	defer func() {
		if !joined {
			cmd.Process.Kill()
			cmd.Wait()
		}
	}()
	if closeErr != nil {
		return closeErr
	}
	fingerprint, err := observeHTTPS(ctx, credentials)
	if err != nil {
		return err
	}
	if err := errors.Join(checkPersistentServiceLocks(true), checkBootStorage(true)); err != nil {
		return err
	}
	if during != nil {
		if err := during(fingerprint); err != nil {
			return err
		}
	}
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		return err
	}
	err = errors.Join(cmd.Wait(), runtimeAbsent(), checkPersistentServiceLocks(false), checkBootStorage(false))
	joined = true
	if err == nil {
		fmt.Printf("PHANTOWD_RC0_TLS_CERTIFICATE phase=%s sha256=%s\n", phase, fingerprint)
	}
	return err
}

func observeHTTPS(ctx context.Context, credentials []byte) (string, error) {
	return observeHTTPSWithProbe(ctx, credentials, nil)
}

func observeHTTPSWithProbe(ctx context.Context, credentials []byte, probe func(*http.Client) error) (string, error) {
	return observeHTTPSAtRevision(ctx, credentials, 1, probe)
}

func observeHTTPSAtRevision(ctx context.Context, credentials []byte, expected uint64, probe func(*http.Client) error) (string, error) {
	identity, err := os.ReadFile(tlsRole)
	if err != nil {
		return "", err
	}
	defer clear(identity)
	return observeHTTPSIdentity(ctx, credentials, identity, expected, probe)
}

func observeHTTPSIdentity(ctx context.Context, credentials, identity []byte, expected uint64, probe func(*http.Client) error) (string, error) {
	public, _ := pem.Decode(identity)
	roots := x509.NewCertPool()
	if public == nil || !roots.AppendCertsFromPEM(pem.EncodeToMemory(public)) {
		return "", errors.New("persistent certificate refused")
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}
	defer transport.CloseIdleConnections()
	jar, err := cookiejar.New(nil)
	if err != nil {
		return "", err
	}
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second, Jar: jar}
	ready, cancelReady := context.WithTimeout(ctx, 12*time.Second)
	defer cancelReady()
	retry := time.NewTicker(100 * time.Millisecond)
	defer retry.Stop()
	fingerprint := ""
	for {
		request, err := http.NewRequestWithContext(ready, http.MethodGet, origin+"/healthz", nil)
		if err != nil {
			return "", err
		}
		response, err := client.Do(request)
		if err == nil {
			response.Body.Close()
			if response.StatusCode == 200 && response.TLS != nil && len(response.TLS.PeerCertificates) > 0 &&
				bytes.Equal(public.Bytes, response.TLS.PeerCertificates[0].Raw) {
				fingerprint = fmt.Sprintf("%x", sha256.Sum256(response.TLS.PeerCertificates[0].Raw))
			}
			break
		}
		select {
		case <-ready.Done():
			return "", fmt.Errorf("supervised HTTPS did not become ready: %w", errors.Join(ready.Err(), err))
		case <-retry.C:
		}
	}
	cancelReady()
	if fingerprint == "" {
		return "", errors.New("supervised HTTPS presented an unexpected health response or certificate")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+"/api/v1/auth/login", bytes.NewReader(credentials))
	if err != nil {
		return "", err
	}
	request.Header.Set("Origin", origin)
	request.Header.Set("Content-Type", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return "", err
	}
	response.Body.Close()
	if response.StatusCode != 200 {
		return "", fmt.Errorf("secure login reply %d", response.StatusCode)
	}
	response, err = client.Get(origin + "/api/v1/nas-services/configuration")
	if err != nil {
		return "", err
	}
	var observed struct {
		Revision uint64
		Applied  bool
	}
	decodeErr := json.NewDecoder(response.Body).Decode(&observed)
	response.Body.Close()
	if response.StatusCode != 200 || decodeErr != nil || observed.Revision != expected || observed.Applied {
		return "", fmt.Errorf("policy readback refused %d", response.StatusCode)
	}
	if probe != nil {
		if err := probe(client); err != nil {
			return "", err
		}
	}
	return fingerprint, nil
}
