// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"
)

const rc0PrebindEnv = "PHANTOWD_RC0_PREBIND"
const rc0ReviewSambaAccounts = "review-accounts"

var errRC0DrainPending = errors.New("RC0 file service drain is pending")
var errRC0ConsoleUnavailable = errors.New("RC0 administrator input requires a foreground console")
var errRC0ConsoleInput = errors.New("RC0 administrator details are invalid or the passwords do not match")

func main() {
	selfTest := flag.Bool("self-test", false, "test the fixed guest-loopback endpoint; QEMU only")
	storageBroker := flag.Bool("storage-broker", false, "serve the local read-only storage broker")
	registryCommit := flag.Bool("commit-volume-registry", false, "persist explicit claims using inherited directory 3; no storage adoption")
	registryExpected := flag.String("expected-registry-revision", "", "explicit expected revision for volume-registry commit")
	reviewRC0Volumes := flag.Bool("review-rc0-volume-registry", false, "report volume registry publication evidence from stopped RC0 state on FD 3")
	confirmRC0Volumes := flag.Bool("confirm-rc0-volume-publication", false, "confirm an already published volume registry from stopped RC0 state on FD 3 and approved registry on FD 4")
	retainRC0VolumeStage := flag.Bool("retain-rc0-volume-stage", false, "preserve an unfinished volume registry stage using stopped RC0 state on FD 3 and the approved current registry on FD 4")
	resumeRC0VolumeStage := flag.Bool("resume-rc0-volume-stage", false, "resume a complete volume registry stage using stopped RC0 state on FD 3, the approved base on FD 4 and intended successor on FD 5")
	provisionNAS := flag.Bool("provision-nas-policy", false, "publish initial NAS policy from stdin under inherited directory 3")
	reviewRC0NASPublication := flag.Bool("review-rc0-nas-publication", false, "report NAS policy publication evidence from stopped RC0 state on FD 3")
	confirmRC0NASPublication := flag.Bool("confirm-rc0-nas-publication", false, "confirm an already published NAS policy using the stopped RC0 state on FD 3 and approved policy on FD 4")
	retainRC0NASStage := flag.Bool("retain-rc0-nas-stage", false, "preserve an unpublished NAS policy transaction using stopped RC0 state on FD 3 and approved previous policy on FD 4")
	var retainRC0NASAttempt uint64
	flag.Func("nas-unpublished-retention-attempt", "numbered retention attempt (1 through 32) for an unpublished RC0 NAS policy", func(value string) error {
		attempt, err := strconv.ParseUint(value, 10, 8)
		if err != nil || attempt == 0 || strconv.FormatUint(attempt, 10) != value {
			return errors.New("expected a positive decimal retention attempt")
		}
		retainRC0NASAttempt = attempt
		return nil
	})
	retainRC0NASReceipt := flag.Bool("retain-rc0-nas-receipt-stage", false, "preserve an interrupted NAS receipt write using stopped RC0 state on FD 3 and approved current policy on FD 4")
	retainRC0NASBase := flag.Bool("retain-rc0-nas-base-stage", false, "preserve an interrupted first NAS policy write using stopped RC0 state on FD 3 and approved current policy on FD 4")
	recoverRC0Network := flag.String("recover-rc0-network-publication", "", "review, retain or confirm the stopped RC0 IPv4 trial journal")
	provisionAdmin := flag.Bool("provision-administrator", false, "initialize administrator from private stdin under inherited directory 3")
	reviewAdmin := flag.Bool("review-administrator", false, "report read-only administrator evidence from the private account directory on FD 3 as the API user")
	reviewRC0Admin := flag.Bool("review-rc0-administrator", false, "report read-only administrator evidence from the stopped RC0 state root on FD 3")
	retainRC0AdminStage := flag.Bool("retain-rc0-administrator-stage", false, "preserve an unpublished administrator stage from the stopped RC0 state root on FD 3")
	recoverRC0AdminPassword := flag.Bool("recover-rc0-administrator-password", false, "replace the administrator password from the stopped RC0 root console")
	writeRC0AdminRecovery := flag.Bool("write-rc0-administrator-recovery", false, "commit administrator recovery using the trusted launcher descriptors")
	expectedRC0AdminRevision := flag.String("expected-administrator-revision", "", "confirmed current administrator revision for offline retention or password recovery")
	provisionRC0 := flag.Bool("provision-rc0-state", false, "provision RC0 from an inherited parent, initial policy, TLS bundle and private admin input")
	resumeRC0 := flag.Bool("resume-rc0-state", false, "resume a complete, independently confirmed RC0 state provision")
	consoleAdmin := flag.Bool("rc0-console-admin", false, "prompt for the administrator on the foreground console during RC0 state provisioning or resumption")
	reviewRC0 := flag.Bool("review-rc0-state", false, "report initial RC0 state layout from inherited directory 3")
	retainRC0 := flag.Bool("retain-incomplete-rc0-state", false, "preserve an incomplete initial RC0 stage on inherited directory 3")
	publishRC0 := flag.Bool("publish-rc0-state", false, "publish the management boot grant from an inherited provisioned-state parent")
	provisionTLS := flag.Bool("provision-rc0-tls", false, "install the initial RC0 TLS identity from private stdin under inherited directory 3")
	provisionIdentities := flag.Bool("provision-rc0-service-identities", false, "initialize the service identity allocation range in inherited RC0 state directory 3")
	resumeIdentities := flag.Bool("resume-rc0-service-identities", false, "complete a stopped RC0 service identity stage with the approved allocation range on stdin and state directory 3")
	retainIdentities := flag.Bool("retain-incomplete-rc0-service-identities", false, "preserve an incomplete stopped RC0 service identity stage with the approved allocation range on stdin and state directory 3")
	provisionSamba := flag.Bool("provision-rc0-samba-state", false, "initialize the Samba state roles in inherited RC0 state directory 3")
	resumeSambaState := flag.Bool("resume-rc0-samba-state", false, "complete or confirm empty Samba state provisioning in inherited RC0 state directory 3")
	reviewSambaState := flag.Bool("review-rc0-samba-state", false, "report Samba provisioning evidence from stopped RC0 state on FD 3")
	provisionNFSState := flag.Bool("provision-rc0-nfs-state", false, "initialize the NFS lock monitor directories in stopped RC0 state on FD 3")
	resumeNFSState := flag.Bool("resume-rc0-nfs-state", false, "complete an interrupted empty NFS lock monitor provision in stopped RC0 state on FD 3")
	reviewNFSState := flag.Bool("review-rc0-nfs-state", false, "review stopped NFS monitor state on FD 3 against independent NAS policy on FD 4")
	prepareNFSRecovery := flag.String("prepare-rc0-nfs-recovery", "", "record a stopped NFS recovery intent for the exact review evidence digest")
	provisionISCSI := flag.Bool("provision-rc0-iscsi-credentials", false, "initialize CHAP credentials using inherited RC0 state and policy confirmation")
	resumeISCSIProvisioning := flag.Bool("resume-rc0-iscsi-provisioning", false, "complete an approved interrupted first CHAP publication with RC0 stopped")
	rotateISCSI := flag.Bool("rotate-rc0-iscsi-credentials", false, "rotate CHAP credentials with management stopped and the boot grant withdrawn")
	reviewISCSIRotation := flag.Bool("review-rc0-iscsi-rotation", false, "report stopped CHAP publication evidence from inherited RC0 state directory 3")
	resumeISCSIRotation := flag.Bool("resume-rc0-iscsi-rotation", false, "confirm an already published CHAP rotation with management stopped and the boot grant withdrawn")
	publishISCSIRotationStage := flag.Bool("publish-rc0-iscsi-rotation-stage", false, "publish an approved CHAP rotation stage using the previous vault on FD 5 and replacement on FD 6")
	expectedISCSIRevision := flag.String("expected-iscsi-credential-revision", "", "confirmed current CHAP vault revision for offline rotation")
	configureSamba := flag.String("configure-rc0-samba-account", "", "review accounts or prepare and rotate a Samba account from inherited RC0 state directory 3")
	sambaIdentityID := flag.String("rc0-samba-identity-id", "", "exact provisioned identity ID for Samba account configuration")
	expectedSambaRevision := flag.String("expected-samba-revision", "", "Samba journal revision for a stopped passdb review or offline rotation change")
	verifySambaCode := flag.Bool("verify-rc0-samba-code", false, "verify the fixed isolated Samba code in this RC0 image")
	runSambaChild := flag.Bool("run-rc0-samba-child", false, "start isolated Samba from inherited supervisor descriptors")
	runSambaStatus := flag.Bool("run-rc0-samba-status", false, "read activity from the inherited isolated Samba root")
	runSambaPing := flag.String("run-rc0-samba-control-ping", "", "check one qualified Samba messaging target inside the inherited root")
	runSambaLogoff := flag.String("run-rc0-samba-control-logoff", "", "deliver one qualified Samba account session logoff inside the inherited root")
	sambaControlAccount := flag.String("rc0-samba-control-account", "", "resolved native account for the inherited Samba logoff worker")
	logoffSamba := flag.String("logoff-rc0-samba-account", "", "disconnect existing sessions for an admitted account through the root control socket")
	expectedSambaRegistry := flag.String("expected-samba-registry-revision", "", "current Samba account registry revision for a root logoff request")
	sambaWorker := flag.String("run-rc0-samba-worker", "", "run a fixed Samba enrollment operation from inherited supervisor descriptors")
	sambaAccount := flag.String("rc0-samba-account", "", "native account for the inherited Samba enrollment operation")
	replaceTLS := flag.Bool("replace-rc0-tls", false, "replace the RC0 TLS identity while management is stopped")
	reviewTLS := flag.Bool("review-rc0-tls", false, "report read-only evidence for the current and staged RC0 TLS roles")
	resumeTLS := flag.Bool("resume-rc0-tls", false, "resume a confirmed staged RC0 TLS publication while management is stopped")
	retainIncompleteTLS := flag.Bool("retain-incomplete-rc0-tls", false, "retain an incomplete RC0 TLS stage offline without changing the current identity")
	expectedTLS := flag.String("expected-tls-certificate", "", "SHA-256 fingerprint of the current TLS leaf certificate, or absent for recovery of initial provisioning")
	expectedStagedTLS := flag.String("expected-staged-tls-certificate", "", "SHA-256 fingerprint of the independently approved staged TLS leaf certificate")
	expectedRC0Storage := flag.String("expected-rc0-storage", "", "SHA-256 of the storage approval supplied for RC0 state publication on FD 5")
	superviseRC0 := flag.Bool("supervise-rc0", false, "launch RC0 management from inherited state and policy confirmation")
	superviseRC0Boot := flag.Bool("supervise-rc0-boot", false, "launch RC0 management from the trusted boot handoff")
	rc0BootService := flag.String("rc0-boot-service", "", "manage RC0 boot and report service or state media status")
	reviewUpdateTrial := flag.Bool("review-update-trial", false, "report read-only update trial evidence")
	retainUpdateTrialStage := flag.String("retain-rc0-update-trial-stage", "", "retain a stopped fallback stage using state on FD 3 and the independently pinned approval on FD 4")
	restoreUpdateTrialReview := flag.String("restore-rc0-update-trial-review", "", "restore candidate review from an unconfirmed fallback using state on FD 3 and the independently pinned approval on FD 4")
	reviewTrialFromBoot := flag.Bool("from-rc0-boot", false, "review the trial on the published RC0 management volume")
	compareCurrentBoot := flag.Bool("compare-current-boot", false, "compare update trial evidence with this running Linux boot")
	expectedTrialCandidate := flag.String("expected-trial-candidate", "", "independently verified candidate SHA-256 for update trial review")
	expectedTrialFallback := flag.String("expected-trial-fallback", "", "independently verified fallback SHA-256 for update trial review")
	reviewNASBackup := flag.Bool("review-nas-backup", false, "review a current NAS backup on FD 3 and a proposed backup on FD 4")
	extractNASBackupRevision := flag.String("extract-nas-backup-policy", "", "write the exact saved policy at this revision from a private backup on FD 3")
	expectedNASBackupDigest := flag.String("expected-nas-backup-sha256", "", "independently recorded SHA-256 of the approved NAS backup")
	verifyRestoreDestination := flag.String("verify-restore-destination-uuid", "", "verify the expected filesystem UUID of an ext mount root on stdin")
	verifyLUNAllocation := flag.Bool("verify-lun-allocation", false, "verify RC0-compatible ext4 allocation of a regular file on read-only stdin")
	nasInstallation := flag.String("nas-installation-id", "", "trusted installation ID for NAS policy provisioning")
	nfsTest := flag.String("qemu-nfs-test", "", "fixed NFS integration fixture; QEMU only")
	smbTest := flag.Bool("qemu-smb-test", false, "fixed SMB effective-access fixture; QEMU only")
	mountGuardTest := flag.Bool("qemu-mount-guard-test", false, "fixed descriptor/mount guard fixture; QEMU only")
	mdStackTest := flag.Bool("qemu-md-stack-test", false, "fixed disposable MD stack/mount-guard fixture; QEMU only")
	mdV10Fixture := flag.Bool("qemu-md-v10-fixture", false, "write fixed MD v1.0 metadata to partition 1 on two disposable GPT QEMU disks; QEMU only")
	mdV10BrokerClient := flag.Bool("qemu-md-v10-broker-client", false, "fixed internal MD v1.0 broker client fixture; QEMU only")
	stateTest := flag.String("qemu-state-test", "", "fixed two-boot state fixture; QEMU only")
	identityClient := flag.String("qemu-identity-client", "", "fixed unprivileged identity-channel fixture; QEMU only")
	nasPolicyClient := flag.String("qemu-nas-policy-client", "", "fixed unprivileged NAS-policy fixture; QEMU only")
	identityOwnerService := flag.Bool("qemu-identity-owner-service", false, "fixed root identity-owner service fixture; QEMU only")
	nasOwnerService := flag.Bool("qemu-nas-policy-owner-service", false, "fixed root NAS-policy provider; QEMU only")
	writableConsumer := flag.Bool("qemu-writable-backing-consumer", false, "fixed inherited-descriptor consumer; disposable QEMU only")
	targetConsumer := flag.Bool("qemu-target-backing-consumer", false, "fixed two-descriptor consumer; disposable QEMU only")
	lioCredentialTest := flag.Bool("qemu-lio-credential-test", false, "fixed root credential installation fixture; disposable LIO QEMU only")
	lioTargetTest := flag.Bool("qemu-lio-target-test", false, "fixed complete target lifetime fixture; disposable guarded LIO QEMU only")
	flag.Parse()
	var retainTrialRequested, restoreTrialRequested, trialComparisonRequested bool
	var prepareNFSRecoveryRequested, extractNASBackupRequested, backupPinRequested, restoreDestinationRequested bool
	flag.Visit(func(option *flag.Flag) {
		switch option.Name {
		case "verify-restore-destination-uuid":
			restoreDestinationRequested = true
		case "extract-nas-backup-policy":
			extractNASBackupRequested = true
		case "expected-nas-backup-sha256":
			backupPinRequested = true
		case "prepare-rc0-nfs-recovery":
			prepareNFSRecoveryRequested = true
		case "retain-rc0-update-trial-stage":
			retainTrialRequested = true
		case "restore-rc0-update-trial-review":
			restoreTrialRequested = true
		case "expected-trial-candidate", "expected-trial-fallback":
			trialComparisonRequested = true
		}
	})
	modes := 0
	for _, selected := range []bool{
		*rc0BootService != "", *reviewUpdateTrial, retainTrialRequested, restoreTrialRequested, *reviewNASBackup, extractNASBackupRequested, restoreDestinationRequested, *verifyLUNAllocation, *verifySambaCode, *runSambaChild, *runSambaStatus, *runSambaPing != "", *runSambaLogoff != "", *logoffSamba != "", *sambaWorker != "", *configureSamba != "", *provisionISCSI, *resumeISCSIProvisioning, *rotateISCSI, *reviewISCSIRotation, *resumeISCSIRotation, *publishISCSIRotationStage, *reviewRC0NASPublication, *confirmRC0NASPublication, *retainRC0NASStage, *retainRC0NASReceipt, *retainRC0NASBase, *recoverRC0Network != "",
		*selfTest, *storageBroker, *registryCommit, *reviewRC0Volumes, *confirmRC0Volumes, *retainRC0VolumeStage, *resumeRC0VolumeStage, *provisionNAS, *provisionAdmin, *reviewAdmin, *reviewRC0Admin, *retainRC0AdminStage, *recoverRC0AdminPassword, *writeRC0AdminRecovery, *provisionRC0, *resumeRC0, *reviewRC0, *retainRC0, *publishRC0, *provisionTLS, *provisionIdentities, *resumeIdentities, *retainIdentities, *provisionSamba, *resumeSambaState, *replaceTLS, *reviewTLS, *resumeTLS, *retainIncompleteTLS, *superviseRC0, *superviseRC0Boot, *nfsTest != "", *smbTest, *mountGuardTest,
		*mdStackTest, *mdV10Fixture, *mdV10BrokerClient, *stateTest != "", *identityClient != "", *nasPolicyClient != "", *identityOwnerService, *nasOwnerService, *writableConsumer, *targetConsumer, *lioCredentialTest, *lioTargetTest,
		*reviewSambaState, *provisionNFSState, *resumeNFSState, *reviewNFSState, prepareNFSRecoveryRequested,
	} {
		if selected {
			modes++
		}
	}
	if flag.NArg() != 0 || modes > 1 {
		log.Fatal("unexpected arguments")
	}
	if (*runSambaLogoff != "") != (*sambaControlAccount != "") || (*logoffSamba != "") != (*expectedSambaRegistry != "") {
		log.Fatal("Samba session logoff requires the requested account and its control evidence")
	}
	if extractNASBackupRequested != backupPinRequested {
		log.Fatal("NAS backup policy extraction requires an approved backup digest")
	}
	if !*registryCommit && *registryExpected != "" {
		log.Fatal("registry revision requires commit mode")
	}
	if (*retainRC0AdminStage || *recoverRC0AdminPassword || *writeRC0AdminRecovery) != (*expectedRC0AdminRevision != "") {
		log.Fatal("administrator stage retention or password recovery requires the confirmed current revision")
	}
	if (*rotateISCSI || *resumeISCSIRotation || *publishISCSIRotationStage) != (*expectedISCSIRevision != "") {
		log.Fatal("CHAP rotation requires the confirmed current vault revision")
	}
	if *sambaWorker == "" && *sambaAccount != "" {
		log.Fatal("Samba account requires worker mode")
	}
	if *configureSamba == rc0ReviewSambaAccounts {
		if *sambaIdentityID != "" || *expectedSambaRevision != "" {
			log.Fatal("RC0 Samba account inventory requires only the operation")
		}
	} else if (*configureSamba == "") != (*sambaIdentityID == "") {
		log.Fatal("RC0 Samba account configuration requires the identity ID and operation")
	}
	if *configureSamba == "" && *expectedSambaRevision != "" {
		log.Fatal("Samba journal revision requires RC0 account configuration")
	}
	if (*replaceTLS || *publishRC0 || *resumeTLS || *retainIncompleteTLS) != (*expectedTLS != "") {
		log.Fatal("RC0 TLS replacement, state publication and recovery require an expected current TLS identity")
	}
	if *resumeTLS != (*expectedStagedTLS != "") {
		log.Fatal("RC0 TLS resumption requires the expected staged certificate fingerprint")
	}
	if !*publishRC0 && *expectedRC0Storage != "" {
		log.Fatal("RC0 storage approval fingerprint requires state publication mode")
	}
	if retainRC0NASAttempt != 0 && !*retainRC0NASStage {
		log.Fatal("numbered NAS retention requires unpublished stage recovery mode")
	}
	if !*provisionNAS && !*provisionRC0 && !*resumeRC0 && !*provisionISCSI && !*resumeISCSIProvisioning && !*rotateISCSI && !*resumeISCSIRotation && !*publishISCSIRotationStage && !*publishRC0 && !*superviseRC0 && !*reviewRC0NASPublication && !*confirmRC0NASPublication && !*retainRC0NASStage && !*retainRC0NASReceipt && !*retainRC0NASBase && !*reviewNFSState && !prepareNFSRecoveryRequested && *nasInstallation != "" {
		log.Fatal("NAS installation ID requires provisioning, publication or supervision mode")
	}
	if *consoleAdmin && !*provisionRC0 && !*resumeRC0 {
		log.Fatal("RC0 console administrator input requires state provisioning or resumption")
	}
	if *compareCurrentBoot && !*reviewUpdateTrial {
		log.Fatal("boot comparison requires update trial review mode")
	}
	if *reviewTrialFromBoot && !*reviewUpdateTrial {
		log.Fatal("RC0 boot source requires update trial review mode")
	}
	if trialComparisonRequested {
		if !*reviewUpdateTrial {
			log.Fatal("expected trial images require update trial review mode")
		}
		if *expectedTrialCandidate == "" || *expectedTrialFallback == "" {
			log.Fatal("update trial evidence unavailable: both expected image digests are required")
		}
	}
	if *retainRC0 {
		if err := retainInheritedIncompleteRC0State(); err != nil {
			log.Fatal("RC0 initial state retention refused or requires review")
		}
		return
	}
	if *reviewRC0 {
		if err := writeInheritedRC0StateReview(os.Stdout); err != nil {
			log.Fatal("RC0 initial state evidence unavailable")
		}
		return
	}
	if *reviewTLS {
		if err := writeInheritedRC0TLSReview(os.Stdout, os.Getenv(publicOriginEnv)); err != nil {
			log.Fatal("RC0 TLS evidence unavailable")
		}
		return
	}
	if *resumeTLS {
		if err := resumeInheritedRC0TLS(os.Getenv(publicOriginEnv), *expectedTLS, *expectedStagedTLS); err != nil {
			log.Fatal("RC0 TLS resumption refused or requires review")
		}
		return
	}
	if *retainIncompleteTLS {
		if err := retainInheritedIncompleteRC0TLS(os.Getenv(publicOriginEnv), *expectedTLS); err != nil {
			log.Fatal("RC0 incomplete TLS stage retention refused or requires review")
		}
		return
	}
	if *reviewUpdateTrial {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		err := writeUpdateTrialReview(ctx, os.Stdout, *reviewTrialFromBoot, *compareCurrentBoot, *expectedTrialCandidate, *expectedTrialFallback)
		stop()
		if err != nil {
			log.Fatal("update trial evidence unavailable")
		}
		return
	}
	if retainTrialRequested || restoreTrialRequested {
		approval := *retainUpdateTrialStage
		if restoreTrialRequested {
			approval = *restoreUpdateTrialReview
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		err := recoverInheritedRC0FallbackPublication(ctx, approval, restoreTrialRequested)
		stop()
		if err != nil {
			log.Fatal("RC0 fallback publication recovery refused or requires review")
		}
		return
	}
	if *reviewNASBackup {
		if err := writeInheritedNASBackupReview(os.Stdout); err != nil {
			log.Fatal("NAS backup review refused or unavailable")
		}
		return
	}
	if extractNASBackupRequested {
		if err := writeInheritedNASBackupPolicy(os.Stdout, *extractNASBackupRevision, *expectedNASBackupDigest); err != nil {
			log.Fatal("NAS backup policy extraction refused or unavailable")
		}
		return
	}
	if restoreDestinationRequested {
		if err := writeRestoreDestinationReview(os.Stdout, *verifyRestoreDestination); err != nil {
			log.Fatal("RC0 restore destination UUID could not be verified")
		}
		return
	}
	if *verifyLUNAllocation {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		err := writeLUNAllocationReview(ctx, os.Stdout)
		cancel()
		if err != nil {
			log.Fatal("RC0 LUN allocation could not be verified")
		}
		return
	}
	if *logoffSamba != "" {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		err := logoffRC0SambaAccount(ctx, *logoffSamba, *expectedSambaRegistry)
		stop()
		if err != nil {
			log.Fatal(err)
		}
		return
	}
	if *rc0BootService != "" {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		err := manageRC0BootService(ctx, *rc0BootService)
		stop()
		if errors.Is(err, errRC0DrainPending) {
			log.Fatal(errRC0DrainPending)
		}
		if err != nil {
			var startup *rc0StartupError
			if errors.As(err, &startup) {
				log.Fatalf("RC0 boot service requires review (%s)", startup)
			}
			log.Fatal("RC0 boot service requires review")
		}
		return
	}
	if *superviseRC0 || *superviseRC0Boot {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		var err error
		if *superviseRC0Boot {
			err = runRC0BootManagement(ctx, nil, nil)
		} else {
			err = runRC0Management(ctx, *nasInstallation, os.Getenv(listenAddressEnv), os.Getenv(publicOriginEnv))
		}
		stop()
		if err != nil {
			log.Fatal("RC0 management startup or shutdown requires review")
		}
		return
	}
	if *provisionNAS {
		if err := provisionInheritedNASPolicy(*nasInstallation); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *reviewRC0NASPublication {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		err := writeInheritedRC0NASPublicationReview(ctx, *nasInstallation, os.Stdout)
		stop()
		if err != nil {
			log.Fatal("RC0 NAS policy publication evidence unavailable")
		}
		return
	}
	if *recoverRC0Network != "" {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		err := recoverInheritedRC0NetworkPublication(ctx, *recoverRC0Network, os.Stdout)
		stop()
		if err != nil {
			log.Fatal("RC0 IPv4 trial publication requires review")
		}
		return
	}
	if *confirmRC0NASPublication || *retainRC0NASStage || *retainRC0NASReceipt || *retainRC0NASBase {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		recover := confirmInheritedRC0NASPublication
		if *retainRC0NASStage {
			if retainRC0NASAttempt == 0 {
				retainRC0NASAttempt = 1
			}
			recover = func(ctx context.Context, installation string) error {
				return retainInheritedRC0NASStage(ctx, installation, retainRC0NASAttempt)
			}
		} else if *retainRC0NASReceipt {
			recover = retainInheritedRC0NASReceiptStage
		} else if *retainRC0NASBase {
			recover = retainInheritedRC0NASBaseStage
		}
		err := recover(ctx, *nasInstallation)
		stop()
		if err != nil {
			log.Fatal("RC0 NAS policy publication requires review")
		}
		return
	}
	if *reviewISCSIRotation {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		err := writeInheritedRC0ISCSIRotationReview(ctx, os.Stdout)
		stop()
		if err != nil {
			log.Fatal("RC0 iSCSI credential publication evidence unavailable")
		}
		return
	}
	if *rotateISCSI || *resumeISCSIRotation || *publishISCSIRotationStage {
		revision, err := strconv.ParseUint(*expectedISCSIRevision, 10, 64)
		if err != nil || revision == 0 {
			log.Fatal("CHAP rotation requires a valid nonzero vault revision")
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		switch {
		case *publishISCSIRotationStage:
			err = publishInheritedRC0ISCSIRotationStage(ctx, *nasInstallation, revision)
		case *resumeISCSIRotation:
			err = resumeInheritedRC0ISCSIRotation(ctx, *nasInstallation, revision, os.Stdin)
		default:
			err = rotateInheritedRC0ISCSICredentials(ctx, *nasInstallation, revision, os.Stdin)
		}
		stop()
		if err != nil {
			log.Fatal("RC0 iSCSI credential rotation refused or requires review")
		}
		return
	}
	if *provisionISCSI || *resumeISCSIProvisioning {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		operation := provisionInheritedRC0ISCSICredentials
		if *resumeISCSIProvisioning {
			operation = resumeInheritedRC0ISCSIProvisioning
		}
		err := operation(ctx, *nasInstallation, os.Stdin)
		stop()
		if err != nil {
			log.Fatal("RC0 iSCSI credential provisioning refused or requires review")
		}
		return
	}
	if *configureSamba != "" {
		var revision uint64
		if *expectedSambaRevision != "" {
			var err error
			revision, err = strconv.ParseUint(*expectedSambaRevision, 10, 64)
			if err != nil || revision == 0 || strconv.FormatUint(revision, 10) != *expectedSambaRevision {
				log.Fatal("Samba account operation requires a valid nonzero journal revision")
			}
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		err := configureInheritedRC0SambaAccount(ctx, *configureSamba, *sambaIdentityID, revision, os.Stdin, os.Stdout)
		stop()
		if errors.Is(err, errRC0ConsoleUnavailable) {
			log.Fatal("RC0 Samba input requires a foreground console")
		}
		if errors.Is(err, errRC0ConsoleInput) {
			log.Fatal("RC0 Samba password is invalid or confirmation does not match")
		}
		if err != nil {
			log.Fatal("RC0 Samba account configuration requires review")
		}
		return
	}
	if *verifySambaCode {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		err := verifyRC0SambaCode(ctx)
		stop()
		if err != nil {
			log.Fatal("RC0 Samba runtime code requires review")
		}
		return
	}
	if *runSambaChild {
		if err := runRC0SambaChild(context.Background()); err != nil {
			log.Fatal("RC0 Samba child requires review: ", err)
		}
		return
	}
	if *runSambaStatus || *runSambaPing != "" || *runSambaLogoff != "" {
		destination := *runSambaPing
		if *runSambaLogoff != "" {
			destination = *runSambaLogoff
		}
		exit, err := runRC0SambaStatus(destination, *sambaControlAccount)
		log.Print("RC0 Samba status requires review: ", err)
		os.Exit(exit)
		return
	}
	if *sambaWorker != "" {
		if err := runRC0SambaWorker(context.Background(), *sambaWorker, *sambaAccount); err != nil {
			log.Fatal("RC0 Samba enrollment worker requires review: ", err)
		}
		return
	}
	if *provisionSamba || *resumeSambaState {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		err := provisionInheritedRC0SambaState(ctx, *resumeSambaState)
		stop()
		if err != nil {
			log.Fatal("RC0 Samba state requires review")
		}
		return
	}
	if *reviewSambaState {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		err := writeInheritedRC0SambaStateReview(ctx, os.Stdout)
		stop()
		if err != nil {
			log.Fatal("RC0 Samba state review failed")
		}
		return
	}
	if prepareNFSRecoveryRequested {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		err := prepareInheritedRC0NFSRecovery(ctx, *nasInstallation, *prepareNFSRecovery, os.Stdout)
		stop()
		if err != nil {
			log.Fatal("RC0 NFS lock recovery preparation requires review")
		}
		return
	}
	if *reviewNFSState {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		err := writeInheritedRC0NFSRecoveryReview(ctx, *nasInstallation, os.Stdout)
		stop()
		if err != nil {
			log.Fatal("RC0 NFS lock recovery requires review")
		}
		return
	}
	if *provisionNFSState || *resumeNFSState {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		err := provisionInheritedRC0NFSState(ctx, *resumeNFSState)
		stop()
		if err != nil {
			log.Fatal("RC0 NFS lock monitor state requires review")
		}
		return
	}
	if *provisionRC0 || *resumeRC0 {
		signals := []os.Signal{os.Interrupt, syscall.SIGTERM}
		if *consoleAdmin {
			signals = append(signals, syscall.SIGHUP, syscall.SIGQUIT)
		}
		ctx, stop := signal.NotifyContext(context.Background(), signals...)
		err := provisionInheritedRC0State(ctx, os.Stdin, *nasInstallation, os.Getenv(publicOriginEnv), *resumeRC0, *consoleAdmin)
		stop()
		if errors.Is(err, errRC0ConsoleUnavailable) || errors.Is(err, errRC0ConsoleInput) {
			log.Fatal(err)
		}
		if err != nil {
			log.Fatal("RC0 state provisioning refused or requires review")
		}
		return
	}
	if *publishRC0 {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		err := publishInheritedRC0State(ctx, *nasInstallation, os.Getenv(listenAddressEnv), os.Getenv(publicOriginEnv), *expectedTLS, *expectedRC0Storage)
		stop()
		if err != nil {
			log.Fatal("RC0 state publication refused or requires review")
		}
		return
	}
	if *provisionAdmin {
		if err := provisionInheritedAdministrator(context.Background(), os.Stdin); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *retainRC0AdminStage {
		revision, err := strconv.ParseUint(*expectedRC0AdminRevision, 10, 64)
		if err != nil || revision == 0 || retainInheritedRC0AdministratorStage(revision) != nil {
			log.Fatal("administrator stage retention refused or requires review")
		}
		return
	}
	if *recoverRC0AdminPassword || *writeRC0AdminRecovery {
		revision, err := strconv.ParseUint(*expectedRC0AdminRevision, 10, 64)
		if err != nil || revision == 0 || strconv.FormatUint(revision, 10) != *expectedRC0AdminRevision {
			log.Fatal("administrator password recovery requires a valid nonzero revision")
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		if *recoverRC0AdminPassword {
			err = recoverInheritedRC0AdministratorPassword(ctx, revision)
		} else {
			err = writeInheritedRC0AdministratorRecovery(ctx, revision, os.Stdin)
		}
		stop()
		if errors.Is(err, errRC0ConsoleUnavailable) || errors.Is(err, errRC0ConsoleInput) {
			log.Fatal(err)
		}
		if err != nil {
			log.Fatal("administrator password recovery refused or requires review")
		}
		return
	}
	if *reviewRC0Admin || *reviewAdmin {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		review := writeInheritedAdministratorReview
		if *reviewRC0Admin {
			review = writeInheritedRC0AdministratorReview
		}
		err := review(ctx, os.Stdout)
		cancel()
		if err != nil {
			log.Fatal("administrator evidence unavailable; stop management and review the state")
		}
		return
	}
	if *provisionTLS || *replaceTLS {
		if err := provisionInheritedRC0TLS(os.Stdin, os.Getenv(publicOriginEnv), *expectedTLS); err != nil {
			if errors.Is(err, syscall.ENOSPC) {
				log.Fatal("RC0 TLS state filesystem is full. Review the TLS roles before retrying.")
			}
			log.Fatal(err)
		}
		return
	}
	if *provisionIdentities || *resumeIdentities || *retainIdentities {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		err := provisionInheritedRC0ServiceIdentities(ctx, os.Stdin, *resumeIdentities, *retainIdentities)
		stop()
		if err != nil {
			log.Fatal("RC0 service identity provisioning requires review")
		}
		return
	}
	if *registryCommit {
		if err := commitInheritedVolumeRegistry(*registryExpected); err != nil {
			fmt.Fprintln(os.Stderr, "PHANTOWD_REGISTRY_COMMIT_ERROR", err)
			os.Exit(1)
		}
		return
	}
	if *reviewRC0Volumes {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err := writeInheritedRC0VolumeReview(ctx, os.Stdout)
		cancel()
		if err != nil {
			log.Fatal("RC0 volume registry evidence unavailable; stop management and review the state")
		}
		return
	}
	if *confirmRC0Volumes || *retainRC0VolumeStage || *resumeRC0VolumeStage {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		operation := confirmInheritedRC0VolumePublication
		switch {
		case *retainRC0VolumeStage:
			operation = retainInheritedRC0VolumeStage
		case *resumeRC0VolumeStage:
			operation = resumeInheritedRC0VolumeStage
		}
		err := operation(ctx)
		stop()
		if err != nil {
			log.Fatal("RC0 volume registry publication requires review")
		}
		return
	}
	if *writableConsumer {
		if err := runQEMUWritableBackingConsumer(); err != nil {
			fmt.Fprintln(os.Stderr, "PHANTOWD_WRITABLE_CONSUMER_ERROR fixture refused")
			os.Exit(1)
		}
		return
	}
	if *lioTargetTest {
		if runQEMULIOTargetTest() != nil {
			fmt.Fprintln(os.Stderr, "PHANTOWD_LIO_ERROR phase=owned-target")
			os.Exit(1)
		}
		return
	}
	if *lioCredentialTest {
		if runQEMULIOCredentialTest() != nil {
			fmt.Fprintln(os.Stderr, "PHANTOWD_LIO_ERROR phase=typed-credentials")
			os.Exit(1)
		}
		return
	}
	if *targetConsumer {
		if err := runQEMUTargetBackingConsumer(); err != nil {
			fmt.Fprintln(os.Stderr, "PHANTOWD_TARGET_CONSUMER_ERROR fixture refused")
			os.Exit(1)
		}
		return
	}
	if *storageBroker {
		if err := runStorageBroker(); err != nil {
			fmt.Fprintln(os.Stderr, "PHANTOWD_STORAGE_BROKER_ERROR startup refused")
			os.Exit(1)
		}
		return
	}
	if *identityClient != "" {
		if err := runQEMUIdentityClient(*identityClient); err != nil {
			fmt.Fprintln(os.Stderr, "PHANTOWD_API_ERROR identity channel fixture failed")
			os.Exit(1)
		}
		return
	}
	if *nasPolicyClient != "" {
		if runQEMUNASPolicyClient(*nasPolicyClient) != nil {
			fmt.Fprintln(os.Stderr, "PHANTOWD_NAS_POLICY_CHANNEL_ERROR fixed client refused")
			os.Exit(1)
		}
		return
	}
	if *identityOwnerService {
		if err := runQEMUIdentityOwnerService(); err != nil {
			fmt.Fprintln(os.Stderr, "PHANTOWD_IDENTITY_OWNER_ERROR startup refused")
			os.Exit(1)
		}
		return
	}
	if *nasOwnerService {
		if runQEMUNASPolicyOwnerService() != nil {
			fmt.Fprintln(os.Stderr, "PHANTOWD_NAS_PROVIDER_ERROR startup refused")
			os.Exit(1)
		}
		return
	}
	if *stateTest != "" {
		if err := runQEMUStateTest(*stateTest); err != nil {
			fmt.Fprintf(os.Stderr, "PHANTOWD_API_ERROR %v\n", err)
			os.Exit(1)
		}
		return
	}
	if *mountGuardTest {
		if err := runQEMUMountGuardTest(); err != nil {
			fmt.Fprintf(os.Stderr, "PHANTOWD_API_ERROR %v\n", err)
			os.Exit(1)
		}
		return
	}
	if *mdStackTest {
		if err := runQEMUMDStackTest(); err != nil {
			fmt.Fprintf(os.Stderr, "PHANTOWD_API_ERROR %v\n", err)
			os.Exit(1)
		}
		return
	}
	if *mdV10Fixture {
		if err := runQEMUMDV10Fixture(); err != nil {
			fmt.Fprintf(os.Stderr, "PHANTOWD_API_ERROR MD v1.0 QEMU fixture failed: %v\n", err)
			os.Exit(1)
		}
		if err := runQEMUMDV10M34Fixture(); err != nil {
			fmt.Fprintf(os.Stderr, "PHANTOWD_API_ERROR MD v1.0/M3.4 QEMU fixture failed: %v\n", err)
			os.Exit(1)
		}
		return
	}
	if *mdV10BrokerClient {
		if err := runQEMUMDV10BrokerClient(); err != nil {
			fmt.Fprintln(os.Stderr, "PHANTOWD_MD_V10_BROKER_ERROR fixed read-only broker observation failed")
			os.Exit(1)
		}
		return
	}
	if *smbTest {
		if err := runQEMUSMBTest(); err != nil {
			fmt.Fprintf(os.Stderr, "PHANTOWD_API_ERROR %v\n", err)
			os.Exit(1)
		}
		return
	}
	if *nfsTest != "" {
		if err := runQEMUNFSTest(*nfsTest); err != nil {
			fmt.Fprintf(os.Stderr, "PHANTOWD_API_ERROR %v\n", err)
			os.Exit(1)
		}
		return
	}
	if *selfTest {
		if err := runSelfTest(); err != nil {
			fmt.Fprintf(os.Stderr, "PHANTOWD_API_ERROR %v\n", err)
			os.Exit(1)
		}
		return
	}
	if os.Geteuid() == 0 {
		log.Fatal("refusing to serve as root")
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	accounts, err := openConfiguredAccountStore(os.Getenv("PHANTOWD_STATE_DIR"), os.Getenv("PHANTOWD_STATE_FD"))
	if err != nil {
		log.Fatal("account state is unavailable or insecure")
	}
	defer accounts.Close()
	if !developmentBrowserEnrollment {
		if configured, err := accounts.configured(); err != nil || !configured {
			log.Fatal("administrator must be provisioned locally before API startup")
		}
	}
	transport, err := loadAPITransportConfig()
	if err != nil {
		log.Fatal("API transport configuration is invalid")
	}
	shareDirectory, serviceDirectory := os.Getenv("PHANTOWD_SHARE_STATE_DIR"), os.Getenv("PHANTOWD_SERVICE_STATE_DIR")
	if validateServiceStateOptions(serviceDirectory, shareDirectory, transport) != nil {
		log.Fatal("service configuration options are invalid")
	}
	nasChannel := os.Getenv("PHANTOWD_NAS_POLICY_SOCKET")
	var boundListener net.Listener
	if prebind := os.Getenv(rc0PrebindEnv); prebind != "" {
		if prebind != "1" || developmentBrowserEnrollment || transport.TLSConfig == nil || nasChannel == "" {
			log.Fatal("invalid RC0 supervised listener configuration")
		}
		// The managed supervisor acknowledges the original policy peer. Bind
		// first so an occupied or unavailable address cannot race that receipt.
		boundListener, err = net.Listen("tcp", transport.Address)
		if err != nil {
			log.Fatal("RC0 HTTPS listener could not be bound")
		}
		defer boundListener.Close()
	}
	auth := newAuthController(accounts, transport.AllowedOrigin)
	auth.setupDisabled = !developmentBrowserEnrollment
	nas, networkTrial, closeNAS, err := openNASPolicyHTTP(auth, nasChannel, shareDirectory != "" || serviceDirectory != "", transport.TLSConfig != nil)
	if err != nil {
		log.Fatal("NAS policy channel configuration is unavailable")
	}
	defer closeNAS()
	if network := os.Getenv(rc0NetworkTrialEnv); network == "" {
		networkTrial = nil
	} else if network != "1" || networkTrial == nil || developmentBrowserEnrollment {
		log.Fatal("invalid RC0 network confirmation configuration")
	}
	readPolicy, closePolicy, err := openSharePolicyReader(shareDirectory)
	if err != nil {
		log.Fatal("share configuration storage is unavailable or insecure")
	}
	defer closePolicy()
	serviceState, closeServiceState, err := openDevelopmentServiceState(serviceDirectory)
	if err != nil {
		log.Fatal("development service configuration storage is unavailable")
	}
	defer closeServiceState()
	managementSHA256 := runningManagementExecutableSHA256()
	collectDiagnostics := transport.withTLSCertificateObservation(func() (systemSnapshot, error) {
		snapshot, err := collectLiveSystem()
		snapshot.ManagementSHA256 = managementSHA256
		return snapshot, err
	})
	server := newConfiguredServer(newHandlerWithNetworkTrial(collectDiagnostics, func() (storageSnapshot, error) {
		return collectStorageFromBroker()
	}, func() mdArraySnapshot {
		return collectMDArrayInventory(os.DirFS("/proc"), os.DirFS("/sys"), time.Now())
	}, func() (mountSnapshot, error) {
		return collectMountInventory(os.DirFS("/proc"), time.Now())
	}, auth, readPolicy, serviceState, func(ctx context.Context) (storageGPTObservationSummary, error) {
		return observeGPTPartitionIdentityFromBroker(ctx)
	}, nas, networkTrial), transport)
	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)
		<-ctx.Done()
		shutdown, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		_ = server.Shutdown(shutdown)
	}()
	log.Printf("PhantoWD development diagnostics listening on %s", server.Addr)
	serve := server.ListenAndServe
	if boundListener != nil {
		serve = func() error { return server.ServeTLS(boundListener, "", "") }
	} else if transport.TLSConfig != nil {
		serve = func() error { return server.ListenAndServeTLS("", "") }
	}
	if err := serve(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal("diagnostics server failed")
	}
	<-shutdownDone
	if closeNAS() != nil {
		log.Fatal("NAS policy channel disposal requires review")
	}
}
