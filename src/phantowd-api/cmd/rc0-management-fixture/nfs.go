// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const (
	rc0NFSServer     = "192.0.2.1"
	rc0NFSAllowed    = "192.0.2.2"
	rc0NFSDenied     = "192.0.2.3"
	rc0NFSControl    = rc0NFSServer + ":30001"
	rc0NFSExport     = "fixture-export"
	rc0NFSClientDir  = "/run/rc0-nfs-client"
	rc0NFSGreeting   = "original RC0 export\n"
	rc0NFSReply      = "RC0 peer write\n"
	nfsInheritedFile = "created-after-restore"
	nfsInheritedData = "RC0 NFS default ACL inherited after restore\n"
)

var nfsArchiveWrites = [...]struct{ name, contents string }{
	{"rollback-seed", "NFS write before the candidate boot\n"},
	{"rollback-candidate", "NFS write from the candidate boot\n"},
	{"rollback-fallback", "NFS write after returning to the fallback\n"},
}

func nfsArchiveIndex(phase string) int {
	switch phase {
	case "nfs-archive-seed-server", "nfs-archive-seed-client":
		return 0
	case "nfs-archive-candidate-server", "nfs-archive-candidate-client", "nfs-archive-interrupt-server", "nfs-archive-interrupt-client":
		return 1
	case "nfs-archive-fallback-server", "nfs-archive-fallback-client":
		return 2
	default:
		return -1
	}
}

func checkNFSArchiveWrites(directory string, count, uid, gid int) error {
	for _, write := range nfsArchiveWrites[:count] {
		if err := verifyNFSWritePayload(directory+"/"+write.name, write.contents, uid, gid); err != nil {
			return fmt.Errorf("retained NFS checkpoint %q: %w", write.name, err)
		}
	}
	return nil
}

func nfsServer(ctx context.Context, credentials []byte, phase string) error {
	archive := nfsArchiveIndex(phase)
	storageLoss := phase == "nfs-storage-loss-server"
	lockInterrupt := phase == "nfs-lock-interrupt-server"
	lockReopen := phase == "nfs-lock-reopen-server"
	lockReclaim := phase == "nfs-lock-reclaim-server"
	lockIntentVerify := phase == "nfs-lock-intent-verify-server"
	lockBootUnreachable := phase == "nfs-lock-boot-recovery-unreachable-server"
	lockBootRecovery := phase == "nfs-lock-boot-recovery-server" || lockBootUnreachable
	lockBootPreparation := phase == "nfs-lock-boot-preparation-server"
	lockBootPromoted := phase == "nfs-lock-boot-promoted-server"
	lockRetryReview := phase == "nfs-lock-boot-retry-review-server"
	proveMonitorState := phase == "nfs-server" && fixtureLockdGuarded()
	if (lockInterrupt || lockReopen || lockReclaim || lockIntentVerify || lockBootRecovery || lockBootPromoted || lockRetryReview || lockBootPreparation) && !fixtureLockdGuarded() {
		return errors.New("NFS interruption requires the guarded lock manager")
	}
	nic, err := nfsInterface("52:54:00:12:34:01")
	if err != nil {
		return err
	}
	if err := setNFSIPv4(ctx, nic, rc0NFSServer); err != nil {
		return err
	}
	uid, gid, err := nfsAnonymousIdentity()
	if err != nil {
		return err
	}
	volume := fmt.Sprintf(`"volumes":[{"id":"boot-data","filesystem_uuid":%q}]`, storageUUID)
	confirmed := strings.Replace(policy, `"volumes":[]`, volume, 1)
	confirmed = strings.Replace(confirmed, `"exports":[]`, fixtureNFSExport(uid, gid), 1)
	dir := storageSource + "/" + rc0NFSExport
	if archive <= 0 && !lockReopen && !lockReclaim && !lockIntentVerify && !lockBootRecovery && !lockBootPromoted && !lockRetryReview && !lockBootPreparation {
		if err := seed(ctx, credentials, confirmed, false); err != nil {
			return fmt.Errorf("NFS state provisioning: %w", err)
		}
		if proveMonitorState || lockInterrupt {
			if err := proveNFSStateProvision(ctx); err != nil {
				return fmt.Errorf("NFS monitor state: %w", err)
			}
		}
		if _, err := prepareFixtureNFSFolder(uid, gid, !storageLoss); err != nil {
			return err
		}
	}
	if archive >= 0 || lockReopen || lockReclaim || lockIntentVerify || lockBootRecovery || lockBootPromoted || lockRetryReview || lockBootPreparation {
		raw, err := os.ReadFile(root + "/nas-policy/nas-services.json")
		if err != nil || string(raw) != confirmed {
			return errors.Join(errors.New("retained NFS policy differs from the original confirmed bytes"), err)
		}
	}
	if archive >= 0 {
		if err := checkNFSArchiveWrites(dir, archive, uid, gid); err != nil {
			return err
		}
	}
	if err := os.WriteFile(proof, []byte(confirmed), 0600); err != nil {
		return err
	}
	if err := prepareStorageApproval(nic.Index); err != nil {
		return err
	}

	if lockReclaim {
		return rehearseNFSLockReclaim(ctx, confirmed, dir, uid, gid)
	}
	if lockBootPreparation {
		return checkpointNFSRecoveryPreparation(ctx, confirmed, dir, uid, gid)
	}
	if lockBootRecovery {
		return rehearseNFSBootRecovery(ctx, confirmed, dir, uid, gid, lockBootUnreachable)
	}
	if lockBootPromoted {
		return verifyPromotedNFSAfterReboot(ctx, confirmed, dir, uid, gid)
	}
	if lockRetryReview {
		return verifyNFSRetryAfterReboot(ctx, confirmed, dir, uid, gid)
	}
	if lockIntentVerify {
		if err := verifyNFSWritePayload(dir+"/"+nfsLockCheckpoint, nfsLockPayload, uid, gid); err != nil {
			return err
		}
		return verifyNFSIntentAfterReboot(ctx, confirmed)
	}
	if lockReopen {
		if err := proveNFSRecoveryReview(ctx, confirmed); err != nil {
			return err
		}
	}
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.ParseIP(rc0NFSServer), Port: 30001})
	if err != nil {
		return err
	}
	defer listener.Close()
	deadline, _ := ctx.Deadline()
	if err := listener.SetDeadline(deadline); err != nil {
		return err
	}
	publishGrant := func() error {
		return publishInitGrant(ctx, proof, func(plan *bootPlan) {
			plan.PolicySHA256 = fmt.Sprintf("%x", sha256.Sum256([]byte(confirmed)))
		})
	}
	if err := publishGrant(); err != nil {
		return fmt.Errorf("publish NFS boot grant: %w", err)
	}
	fmt.Println("PHANTOWD_RC0_NFS_GRANT policy=confirmed storage=approved ingress=selected")
	if lockReopen {
		if err := verifyNFSReviewRefusal(ctx, proof); err != nil {
			return fmt.Errorf("NFS review with published boot grant: %w", err)
		}
		if err := verifyNFSIntentBootFence(ctx); err != nil {
			return err
		}
		return verifyInterruptedNFSLockState(ctx, dir, uid, gid)
	}
	if proveMonitorState {
		var exit *exec.ExitError
		resume := exec.CommandContext(ctx, api, "--resume-rc0-nfs-state")
		if err := provision(ctx, resume, root, nil); !errors.As(err, &exit) || ctx.Err() != nil {
			return fmt.Errorf("NFS state recovery with a published boot grant: %v", err)
		}
		fmt.Println("PHANTOWD_RC0_NFS_STATE_BOOT_FENCE published_grant=refused")
		if err := proveDirtyMonitorStateRefusal(ctx); err != nil {
			return err
		}
		if err := publishGrant(); err != nil {
			return err
		}
	}
	if err := runInitHook(ctx, "start"); err != nil {
		return fmt.Errorf("RC0 NFS startup: %w", err)
	}
	if err := nfsCommand(ctx, "/usr/sbin/nft", "-j", "list", "table", "inet", "phantowd_nfs"); err != nil {
		return err
	}
	if proveMonitorState {
		if err := nfsCommand(ctx, "/usr/bin/rpcinfo", "-T", "tcp", "127.0.0.1", "100000", "4"); err != nil {
			return fmt.Errorf("local NSM discovery transport: %w", err)
		}
		if err := nfsCommand(ctx, "/usr/bin/rpcinfo", "-T", "udp", "127.0.0.1", "100024", "1"); err != nil {
			return fmt.Errorf("local NSM UDP transport: %w", err)
		}
		fmt.Println("PHANTOWD_RC0_NSM_INGRESS local_tcp_rpcbind=verified local_udp_statd=verified")
	}
	if err := errors.Join(checkBootStorage(true), checkPersistentServiceLocks(true)); err != nil {
		return err
	}
	if err := announceNFSPeer(listener, rc0NFSDenied, deadline); err != nil {
		return err
	}
	client, err := acceptNFSTestPeer(listener, rc0NFSAllowed, deadline)
	if err != nil {
		return err
	}
	defer client.Close()
	if err := readNFSTestMessage(client, "mounted\n"); err != nil {
		return err
	}
	if proveMonitorState || lockInterrupt {
		if err := proveServerNFSLock(ctx, client, dir, uid, gid, lockInterrupt); err != nil {
			return fmt.Errorf("managed NSM lock exchange: %w", err)
		}
	}
	if storageLoss {
		return nfsStorageLossServer(ctx, credentials, client, dir, uid, gid)
	}
	var exit *exec.ExitError
	if err := runInitHook(ctx, "stop"); !errors.As(err, &exit) || ctx.Err() != nil {
		return errors.New("ordinary stop accepted a live NFS client")
	}
	if _, err := observeServiceStatus(ctx, credentials, "nfs", "admitted"); err != nil {
		return fmt.Errorf("management unavailable after refused stop: %w", err)
	}
	if err := errors.Join(checkBootStorage(true), checkPersistentServiceLocks(true)); err != nil {
		return err
	}
	if _, err := io.WriteString(client, "write\n"); err != nil {
		return err
	}
	if phase == "nfs-archive-interrupt-server" {
		if err := readNFSTestMessage(client, "synced\n"); err != nil {
			return err
		}
		if err := checkNFSArchiveWrites(dir, archive+1, uid, gid); err != nil {
			return err
		}
		if err := syncFixtureFilesystems(dir, root); err != nil {
			return err
		}
		if _, err := observeServiceStatus(ctx, credentials, "nfs", "admitted"); err != nil {
			return err
		}
		fmt.Println("PHANTOWD_RC0_NFS_INTERRUPT_SERVER policy=retained ownership=verified data=synced state=synced active=verified")
		<-ctx.Done()
		return errors.New("fixture controller did not interrupt the NFS server")
	}
	if err := readNFSTestMessage(client, "unmounted\n"); err != nil {
		return err
	}
	if archive >= 0 {
		if err := checkNFSArchiveWrites(dir, archive+1, uid, gid); err != nil {
			return err
		}
	} else if err := verifyNFSWrite(dir+"/reply", uid, gid); err != nil {
		return err
	}
	if err := nfsCommand(ctx, api, "--rc0-boot-service=stop-nfs-drained"); err != nil {
		return err
	}
	if err := errors.Join(verifyNFSRelease(ctx), checkBootStorage(false), checkPersistentServiceLocks(false)); err != nil {
		return err
	}
	if proveMonitorState {
		if _, err := os.Lstat("/run/rpc.statd.pid"); !errors.Is(err, os.ErrNotExist) {
			return errors.New("managed NSM pid file remained after drain")
		}
		fmt.Println("PHANTOWD_RC0_NFS_LOCK_MONITOR conflict=verified acquire=verified release=verified supervised_drain=verified")
	}
	if err := withdrawInitGrant(ctx); err != nil {
		return err
	}
	if _, err := io.WriteString(client, "verified\n"); err != nil {
		return err
	}
	fmt.Println("PHANTOWD_RC0_NFS_SERVER boot=init nftables=verified mounted_stop=refused https=preserved write=verified squash=verified drain=confirmed release=verified")
	if archive >= 0 {
		fmt.Printf("PHANTOWD_RC0_NFS_ARCHIVE_SERVER phase=%s prior=%d saved_policy=verified ownership=verified checkpoint=verified\n", phase, archive)
	}
	return nil
}

func fixtureNFSExport(uid, gid int) string {
	return fmt.Sprintf(`"exports":[{"id":"bbbbbbbb-cccc-dddd-eeee-ffffffffffff","volume_id":"boot-data","relative_path":%q,"clients":[{"network":%q,"access":"rw","squash":"all","anonymous_uid":%d,"anonymous_gid":%d,"security":"sys"}]}]`,
		rc0NFSExport, rc0NFSAllowed+"/32", uid, gid)
}

func prepareFixtureNFSFolder(uid, gid int, restored bool) (string, error) {
	dir := storageSource + "/" + rc0NFSExport
	if restored {
		if err := os.Chmod(dir, 0700); err != nil {
			return "", fmt.Errorf("prepare restored NFS export: %w", err)
		}
		if err := createRestoredDefaultACLFiles(dir, nfsInheritedFile, nfsInheritedData); err != nil {
			return "", fmt.Errorf("create files with restored NFS default ACLs: %w", err)
		}
	} else if err := os.Mkdir(dir, 0700); err != nil {
		return "", err
	}
	if err := os.Chown(dir, uid, gid); err != nil {
		return "", err
	}
	if err := os.WriteFile(dir+"/marker", []byte(rc0NFSGreeting), 0644); err != nil {
		return "", err
	}
	return dir, nil
}

func nfsAnonymousIdentity() (int, int, error) {
	account, err := user.Lookup("phantowd")
	if err != nil {
		return 0, 0, err
	}
	uid, userErr := strconv.Atoi(account.Uid)
	gid, groupErr := strconv.Atoi(account.Gid)
	if userErr != nil || groupErr != nil || uid <= 0 || gid <= 0 {
		return 0, 0, errors.New("fixture anonymous identity invalid")
	}
	return uid, gid, nil
}

func verifyNFSWrite(path string, uid, gid int) error {
	return verifyNFSWritePayload(path, rc0NFSReply, uid, gid)
}

func verifyNFSWritePayload(path, payload string, uid, gid int) error {
	data, err := os.ReadFile(path)
	if err != nil || string(data) != payload {
		return errors.Join(errors.New("remote NFS write missing from the original volume"), err)
	}
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil || st.Uid != uint32(uid) || st.Gid != uint32(gid) {
		return errors.Join(errors.New("remote NFS write did not use the confirmed anonymous identity"), err)
	}
	return nil
}

func verifyNFSRelease(ctx context.Context) error {
	threads, err := os.ReadFile("/proc/fs/nfsd/threads")
	if err != nil || strings.TrimSpace(string(threads)) != "0" {
		return errors.Join(errors.New("NFSD threads remain after confirmed stop"), err)
	}
	for _, role := range []string{"/run/phantowd-nfs-state", "/run/rpcbind.sock", "/run/rpcbind.lock", control} {
		if _, err := os.Lstat(role); !os.IsNotExist(err) {
			return fmt.Errorf("NFS shutdown retained %s", role)
		}
	}
	tables, err := exec.CommandContext(ctx, "/usr/sbin/nft", "-j", "list", "tables").CombinedOutput()
	if err != nil || strings.Contains(string(tables), `"phantowd_nfs"`) {
		return fmt.Errorf("NFS packet filter remained after shutdown: %s %w", tables, err)
	}
	return runtimeAbsent()
}

func fixtureLockdGuarded() bool {
	_, err := os.Stat("/etc/init.d/S06phantowd-nfs-profile")
	return err == nil
}

func fixtureNFSPorts() []string {
	ports := []string{"111", "2049", "20048"}
	if fixtureLockdGuarded() {
		ports = append(ports, "20049", "20050")
	}
	return ports
}

func nfsClient(ctx context.Context, phase string) error {
	archive := nfsArchiveIndex(phase)
	storageLoss := phase == "nfs-storage-loss-client"
	lockReclaim := phase == "nfs-lock-live-client"
	lockInterrupt := phase == "nfs-lock-interrupt-client"
	locking := (phase == "nfs-client" || lockInterrupt || lockReclaim) && fixtureLockdGuarded()
	if (lockInterrupt || lockReclaim) && !locking {
		return errors.New("NFS interruption requires lock support on the client")
	}
	nic, err := nfsInterface("52:54:00:12:34:02")
	if err != nil {
		return err
	}
	if err := setNFSIPv4(ctx, nic, rc0NFSDenied); err != nil {
		return err
	}
	probe, err := dialNFSTestPeer(ctx)
	if err != nil {
		return err
	}
	if err := errors.Join(readNFSTestMessage(probe, "ready\n"), probe.Close()); err != nil {
		return err
	}
	dialer := net.Dialer{Timeout: 800 * time.Millisecond}
	probePorts := []string{"2049"}
	if fixtureLockdGuarded() {
		probePorts = append(probePorts, "20049")
		if locking {
			probePorts = append(probePorts, "20050")
		}
	}
	for _, port := range probePorts {
		if err := verifyNFSPeerDrop(ctx, dialer, port); err != nil {
			return err
		}
	}
	if err := setNFSIPv4(ctx, nic, rc0NFSAllowed); err != nil {
		return err
	}
	if fixtureLockdGuarded() {
		lockd, err := dialer.DialContext(ctx, "tcp4", net.JoinHostPort(rc0NFSServer, "20049"))
		if err != nil {
			return fmt.Errorf("listed peer could not reach the NFS lock manager over TCP: %w", err)
		}
		if err := lockd.Close(); err != nil {
			return err
		}
		fmt.Println("PHANTOWD_RC0_LOCKD_INGRESS unlisted_tcp=dropped listed_tcp=connected")
		if locking {
			if err := verifyNFSPeerDrop(ctx, dialer, "20050"); err != nil {
				return err
			}
			fmt.Println("PHANTOWD_RC0_NSM_INGRESS unlisted_tcp=dropped listed_tcp=dropped")
		}
	}
	control, err := dialNFSTestPeer(ctx)
	if err != nil {
		return err
	}
	defer control.Close()
	if locking {
		stopClientMonitor, err := startFixtureClientNSM(ctx, lockReclaim)
		if err != nil {
			return err
		}
		defer stopClientMonitor()
	}
	if err := mountFixtureNFS(ctx, storageLoss, locking); err != nil {
		return err
	}
	if !storageLoss {
		if err := verifyRestoredNFSACL(); err != nil {
			return err
		}
	}
	if _, err := io.WriteString(control, "mounted\n"); err != nil {
		return err
	}
	if locking {
		err := proveClientNFSLock(ctx, control, lockInterrupt, lockReclaim)
		if err != nil || lockReclaim {
			return err
		}
	}
	if err := readNFSTestMessage(control, "write\n"); err != nil {
		return err
	}
	if archive >= 0 {
		uid, gid, err := nfsAnonymousIdentity()
		if err != nil {
			return err
		}
		if err := checkNFSArchiveWrites(rc0NFSClientDir, archive, uid, gid); err != nil {
			return err
		}
		write := nfsArchiveWrites[archive]
		if err := writeFixtureNFSFile(write.name, write.contents); err != nil {
			return err
		}
		if err := checkNFSArchiveWrites(rc0NFSClientDir, archive+1, uid, gid); err != nil {
			return err
		}
	} else if err := writeFixtureNFS(); err != nil {
		return err
	}
	if storageLoss {
		return nfsStorageLossClient(ctx, control)
	}
	if phase == "nfs-archive-interrupt-client" {
		var fs unix.Statfs_t
		if err := unix.Statfs(rc0NFSClientDir, &fs); err != nil || fs.Type != unix.NFS_SUPER_MAGIC {
			return errors.Join(errors.New("NFS filesystem not mounted at the interruption boundary"), err)
		}
		if _, err := io.WriteString(control, "synced\n"); err != nil {
			return err
		}
		fmt.Println("PHANTOWD_RC0_NFS_INTERRUPT_CLIENT prior_files=verified new_write=fsynced readback=verified mount=held")
		<-ctx.Done()
		return errors.New("fixture controller did not interrupt the NFS client")
	}
	if err := unix.Unmount(rc0NFSClientDir, 0); err != nil {
		return err
	}
	if _, err := io.WriteString(control, "unmounted\n"); err != nil {
		return err
	}
	if err := readNFSTestMessage(control, "verified\n"); err != nil {
		return err
	}
	fmt.Println("PHANTOWD_RC0_NFS_CLIENT transport=nfs3-tcp unlisted=dropped read=verified fsync=verified unmount=verified")
	if archive >= 0 {
		fmt.Printf("PHANTOWD_RC0_NFS_ARCHIVE_CLIENT phase=%s prior=%d new_write=verified\n", phase, archive)
	}
	return nil
}

func verifyNFSPeerDrop(ctx context.Context, dialer net.Dialer, port string) error {
	conn, err := dialer.DialContext(ctx, "tcp4", net.JoinHostPort(rc0NFSServer, port))
	if err == nil {
		conn.Close()
		return fmt.Errorf("nftables admitted the peer on TCP port %s", port)
	}
	var timeout net.Error
	if !errors.As(err, &timeout) || !timeout.Timeout() || ctx.Err() != nil {
		return fmt.Errorf("peer did not receive a silent drop on TCP port %s: %w", port, err)
	}
	return nil
}

func mountFixtureNFS(ctx context.Context, storageLoss, locking bool) error {
	options := "vers=3,proto=tcp,mountproto=tcp,soft,timeo=5,retrans=1"
	if locking {
		options += ",lock,local_lock=none"
	} else {
		options += ",nolock"
	}
	if storageLoss {
		options += ",lookupcache=none,actimeo=0"
	}
	if err := os.Mkdir(rc0NFSClientDir, 0700); err != nil {
		return err
	}
	if err := nfsCommand(ctx, "/bin/mount", "-t", "nfs", "-o", options,
		rc0NFSServer+":"+storageTarget+"/"+rc0NFSExport, rc0NFSClientDir); err != nil {
		return err
	}
	var fs unix.Statfs_t
	if err := unix.Statfs(rc0NFSClientDir, &fs); err != nil || fs.Type != unix.NFS_SUPER_MAGIC {
		return errors.Join(errors.New("client did not mount an NFS filesystem"), err)
	}
	if data, err := os.ReadFile(rc0NFSClientDir + "/marker"); err != nil || string(data) != rc0NFSGreeting {
		return errors.Join(errors.New("remote export did not return the original marker"), err)
	}
	return nil
}

func verifyRestoredNFSACL() error {
	if err := verifyRestoredNFSFileACL("readable", "restricted", "RC0 restored NFS file\n"); err != nil {
		return err
	}
	fmt.Println("PHANTOWD_RC0_NFS_RESTORED_ACL ownership=matched mode=matched read=verified denied=verified")
	if err := verifyRestoredNFSFileACL("inherit-readable/"+nfsInheritedFile,
		"inherit-restricted/"+nfsInheritedFile, nfsInheritedData); err != nil {
		return fmt.Errorf("inherited default ACL: %w", err)
	}
	fmt.Println("PHANTOWD_RC0_NFS_RESTORED_DEFAULT_ACL new_file=verified ownership=matched mode=matched read=verified denied=verified write_denied=verified")
	return nil
}

func verifyRestoredNFSFileACL(allowed, denied, expected string) error {
	readable := rc0NFSClientDir + "/" + allowed
	restricted := rc0NFSClientDir + "/" + denied
	var allowedInfo, deniedInfo unix.Stat_t
	if err := errors.Join(unix.Lstat(readable, &allowedInfo), unix.Lstat(restricted, &deniedInfo)); err != nil {
		return fmt.Errorf("inspect restored NFS entries: %w", err)
	}
	if allowedInfo.Mode != unix.S_IFREG|0640 || allowedInfo.Mode != deniedInfo.Mode ||
		allowedInfo.Uid != deniedInfo.Uid || allowedInfo.Gid != deniedInfo.Gid {
		return errors.New("restored NFS permission controls have different type, mode or ownership")
	}
	data, err := os.ReadFile(readable)
	if err != nil || string(data) != expected {
		return errors.Join(errors.New("restored NFS file was not readable with exact contents"), err)
	}
	if _, err := os.ReadFile(restricted); !errors.Is(err, os.ErrPermission) {
		return fmt.Errorf("restored NFS file did not return a permission denial: %v", err)
	}
	file, err := os.OpenFile(readable, os.O_WRONLY, 0)
	if err == nil {
		return errors.Join(errors.New("restored NFS ACL allowed writable access to the readable file"), file.Close())
	}
	if !errors.Is(err, os.ErrPermission) {
		return fmt.Errorf("restored NFS file did not return a write permission denial: %w", err)
	}
	return nil
}

func writeFixtureNFS() error {
	return writeFixtureNFSFile("reply", rc0NFSReply)
}

func writeFixtureNFSFile(name, payload string) error {
	file, err := os.OpenFile(rc0NFSClientDir+"/"+name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = io.WriteString(file, payload)
	return errors.Join(err, file.Sync(), file.Close())
}

func nfsInterface(mac string) (net.Interface, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return net.Interface{}, err
	}
	for _, nic := range interfaces {
		if nic.HardwareAddr.String() == mac {
			return nic, nil
		}
	}
	return net.Interface{}, errors.New("isolated NFS fixture interface absent")
}

func setNFSIPv4(ctx context.Context, nic net.Interface, addr string) error {
	return nfsCommand(ctx, "/sbin/ifconfig", nic.Name, addr, "netmask", "255.255.255.248", "up")
}

func nfsCommand(ctx context.Context, path string, args ...string) error {
	output, err := exec.CommandContext(ctx, path, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %w (%s)", path, err, output)
	}
	return nil
}

func announceNFSPeer(listener *net.TCPListener, address string, deadline time.Time) error {
	conn, err := acceptNFSTestPeer(listener, address, deadline)
	if err != nil {
		return err
	}
	_, err = io.WriteString(conn, "ready\n")
	return errors.Join(err, conn.Close())
}

func acceptNFSTestPeer(listener *net.TCPListener, address string, deadline time.Time) (*net.TCPConn, error) {
	conn, err := listener.AcceptTCP()
	if err != nil {
		return nil, err
	}
	if !conn.RemoteAddr().(*net.TCPAddr).IP.Equal(net.ParseIP(address)) {
		return nil, errors.Join(errors.New("unexpected NFS test peer address"), conn.Close())
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, errors.Join(err, conn.Close())
	}
	return conn, nil
}

func dialNFSTestPeer(ctx context.Context) (net.Conn, error) {
	dialer := net.Dialer{Timeout: 500 * time.Millisecond}
	for {
		conn, err := dialer.DialContext(ctx, "tcp4", rc0NFSControl)
		if err == nil {
			deadline, _ := ctx.Deadline()
			if err := conn.SetDeadline(deadline); err != nil {
				return nil, errors.Join(err, conn.Close())
			}
			return conn, nil
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("NFS peer control unavailable: %w", ctx.Err())
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func readNFSTestMessage(conn net.Conn, expected string) error {
	message := make([]byte, len(expected))
	if _, err := io.ReadFull(conn, message); err != nil {
		return err
	}
	if string(message) != expected {
		return fmt.Errorf("unexpected NFS test peer reply %q", message)
	}
	return nil
}
