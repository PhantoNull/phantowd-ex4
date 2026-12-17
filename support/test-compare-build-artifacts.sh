#!/bin/sh
set -eu

script_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
comparator=${1:-"$script_dir/compare-build-artifacts.sh"}
temporary=$(mktemp -d)
trap 'rm -rf "$temporary"' EXIT HUP INT TERM

make_fixture() {
    directory=$1
    mkdir -p "$directory/qemu-armv5" "$directory/ex4-dtb-research"
    printf 'synthetic-source-commit\n' > "$directory/source-commit.txt"
    for artifact in \
        buildroot-show-info.json license-manifest.csv phantowd-api rootfs.ext2 \
        sbom.cdx.json versatile-pb.dtb zImage; do
        printf 'synthetic-%s\n' "$artifact" > "$directory/qemu-armv5/$artifact"
    done
    printf 'synthetic-ex4-dtb\n' > \
        "$directory/ex4-dtb-research/kirkwood-wd-mycloud-ex4.dtb"
    (
        cd "$directory/qemu-armv5"
        sha256sum zImage versatile-pb.dtb rootfs.ext2 phantowd-api \
            buildroot-show-info.json sbom.cdx.json license-manifest.csv > SHA256SUMS
    )
    (
        cd "$directory/ex4-dtb-research"
        sha256sum kirkwood-wd-mycloud-ex4.dtb > SHA256SUMS
    )
}

expect_rejection() {
    label=$1
    shift
    if sh "$comparator" "$@" > "$temporary/rejection.log" 2>&1; then
        echo "comparator unexpectedly accepted $label" >&2
        exit 1
    fi
}

make_fixture "$temporary/build-a"
make_fixture "$temporary/build-b"
sh "$comparator" "$temporary/build-a" "$temporary/build-b" >/dev/null

cp -a "$temporary/build-b" "$temporary/mismatch"
printf 'tampered\n' >> "$temporary/mismatch/qemu-armv5/rootfs.ext2"
expect_rejection "a modified payload" "$temporary/build-a" "$temporary/mismatch"

cp -a "$temporary/build-b" "$temporary/missing"
rm "$temporary/missing/qemu-armv5/zImage"
expect_rejection "a missing payload" "$temporary/build-a" "$temporary/missing"

cp -a "$temporary/build-b" "$temporary/extra"
printf 'unexpected\n' > "$temporary/extra/unlisted-file"
expect_rejection "an unlisted file" "$temporary/build-a" "$temporary/extra"

cp -a "$temporary/build-b" "$temporary/extra-directory"
mkdir "$temporary/extra-directory/unlisted-directory"
expect_rejection "an unlisted directory" "$temporary/build-a" "$temporary/extra-directory"

cp -a "$temporary/build-b" "$temporary/symlink"
ln -s source-commit.txt "$temporary/symlink/unlisted-symlink"
expect_rejection "a symbolic link" "$temporary/build-a" "$temporary/symlink"

cp -a "$temporary/build-b" "$temporary/bad-manifest"
printf 'invalid manifest entry\n' >> "$temporary/bad-manifest/ex4-dtb-research/SHA256SUMS"
expect_rejection "a malformed checksum manifest" "$temporary/build-a" "$temporary/bad-manifest"

rc0_a="$temporary/rc0-a"
rc0_b="$temporary/rc0-b"
rc0_manifest() {
    (cd "$1/rc0-armv5" && sha256sum zImage versatile-pb.dtb rootfs.ext2 buildroot.config linux.config \
        buildroot-show-info.json sbom.cdx.json license-manifest.csv host-license-manifest.csv \
        legal-files.sha256 > SHA256SUMS)
}

mkdir -p "$rc0_a/rc0-armv5"
cp "$temporary/build-a/source-commit.txt" "$rc0_a/"
for artifact in zImage rootfs.ext2 versatile-pb.dtb buildroot-show-info.json sbom.cdx.json license-manifest.csv; do
    cp "$temporary/build-a/qemu-armv5/$artifact" "$rc0_a/rc0-armv5/"
done
printf 'synthetic Buildroot configuration\n' > "$rc0_a/rc0-armv5/buildroot.config"
printf 'synthetic Linux configuration\n' > "$rc0_a/rc0-armv5/linux.config"
printf 'synthetic host licenses\n' > "$rc0_a/rc0-armv5/host-license-manifest.csv"
printf 'synthetic legal source file receipt\n' > "$rc0_a/rc0-armv5/legal-files.sha256"
rc0_manifest "$rc0_a"
cp -a "$rc0_a" "$rc0_b"
sh "$comparator" --rc0 "$rc0_a" "$rc0_b" >/dev/null
receipt="$script_dir/rc0-reproducibility-receipt.sh"
# The build container invokes this test from its separate /workspace mount.
# Create the checkout used by the receipt fixture entirely inside scratch.
receipt_checkout="$temporary/receipt-checkout"
fixture_git() {
    GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null git "$@"
}
fixture_git init -q --template= --initial-branch=fixture "$receipt_checkout"
fixture_git -C "$receipt_checkout" -c user.name='Receipt Fixture' -c user.email=fixture@invalid \
    -c commit.gpgsign=false commit -q --allow-empty -m 'Synthetic comparison source'
commit=$(fixture_git -C "$receipt_checkout" rev-parse --verify HEAD)
tree=$(fixture_git -C "$receipt_checkout" rev-parse --verify "$commit^{tree}")
printf '%s\n' "$commit" > "$rc0_a/source-commit.txt"
printf '%s\n' "$commit" > "$rc0_b/source-commit.txt"

run_receipt() (
    cd "$receipt_checkout"
    sh "$receipt" "$@"
)

expect_no_receipt() {
    if run_receipt "$@" > "$temporary/receipt" 2> "$temporary/receipt-error"; then
        echo "receipt unexpectedly accepted invalid comparison inputs" >&2
        exit 1
    fi
    test ! -s "$temporary/receipt"
}

expect_no_receipt "$rc0_a" "$rc0_b" 123456789 2
expect_no_receipt --lane-source 123456789 2 extra
expect_no_receipt --lane-source 123456789 02 one
run_receipt --lane-source 123456789 2 one > "$rc0_a/source.txt"
run_receipt --lane-source 123456789 2 two > "$rc0_b/source.txt"
printf '%s\n' format=phantowd-rc0-research-source-v2 "commit=$commit" "tree=$tree" \
    run_id=123456789 run_attempt=2 lane=one flashable=no installable=no > "$temporary/expected-source"
cmp "$temporary/expected-source" "$rc0_a/source.txt"
cp "$rc0_b/source.txt" "$temporary/source-two"
run_receipt "$rc0_a" "$rc0_b" 123456789 2 > "$temporary/receipt"
{
    printf '%s\n' 'format=phantowd-rc0-reproducibility-v2' \
        "commit=$commit" "tree=$tree" run_id=123456789 run_attempt=2 lanes=one,two \
        flashable=no installable=no comparison=byte-for-byte sha256sums=
    cat "$rc0_a/rc0-armv5/SHA256SUMS"
} > "$temporary/expected-receipt"
cmp "$temporary/expected-receipt" "$temporary/receipt"
full_receipt="$temporary/full-receipt"
cp "$temporary/receipt" "$full_receipt"

smb="$temporary/smb"
mkdir "$smb"
cp "$rc0_a/source.txt" "$rc0_a/rc0-armv5/SHA256SUMS" "$smb/"
cat > "$smb/rc0-management.smb-server.log" <<'EOF'
VFS: Mounted root (ext2 filesystem) readonly on device 8:0.
PHANTOWD_RC0_SAMBA_STATE_DIAGNOSTICS absent=verified partial=verified published_empty=verified published_data=verified unsafe=reported collision=reported
PHANTOWD_RC0_SAMBA_STATE_RECOVERY ordinary=refused absent=refused unknown=retained nonempty=retained unsafe=refused published=original retry=verified used=refused collision=refused
PHANTOWD_RC0_SMB_ENROLLMENT cli=verified early_enable=refused replacement=refused live_state=refused
PHANTOWD_RC0_SMB_LISTENING scope=qemu-armv5
PHANTOWD_RC0_SAMBA_SESSION_COUNTS writer=1 peer=0 complete=verified https=authenticated anonymous=refused fields=matched
PHANTOWD_RC0_SAMBA_CONTROL_PING writer=1 peer=0 owned_pid=verified generation=qualified reply=confirmed
PHANTOWD_RC0_SMB_SERVER boot=init storage=approved busy_stop=refused https=preserved drain=verified release=verified
PHANTOWD_RC0_SAMBA_SESSION_COUNTS writer=0 peer=1 complete=verified https=authenticated anonymous=refused fields=matched
PHANTOWD_RC0_SAMBA_CONTROL_PING writer=0 peer=1 owned_pid=verified generation=qualified reply=confirmed
PHANTOWD_RC0_SMB_DISABLED_BOOT boot=init registry_revision=5 samba_revision=11 policy=original peer=verified drain=verified
PHANTOWD_RC0_SAMBA_OWNED_LOGOFF target_before=2 target_after=0 peer_before=1 peer_after=1 stale=refused unknown=refused journal=unchanged
PHANTOWD_RC0_SAMBA_MANAGED_DISABLE target_before=2 target_after=0 peer_before=1 peer_after=1 anonymous=refused csrf=refused stale=refused unknown=refused journal=15 replay=refused
PHANTOWD_RC0_SMB_ROTATION_SERVER live=refused stale=refused disabled=verified replacement_while_disabled=verified explicitly_enabled=verified boot=init https=preserved
PHANTOWD_RC0_SMB_REVIEW_BOOT boot=init https=authenticated anonymous=refused account=review-required service=withheld storage=unbound passdb=unchanged journal_revision=9
PHANTOWD_RC0_SMB_PASSDB_REVIEW boot=withdrawn enabled=observed disabled=observed stale=refused journals=unchanged passdb=unchanged
PHANTOWD_RC0_SMB_RECOVERY_CONSOLE menu=verified masked=verified terminal=restored no_terminal=refused mismatch=refused state_unchanged_on_refusal=verified
PHANTOWD_RC0_SMB_REVIEW_DISABLE same_identity=verified disabled=verified quarantine=preserved stale=refused repeated=unchanged reset=verified
PHANTOWD_RC0_SMB_REVIEW_PASSWORD reset=verified enabled_peer=refused stale=refused disabled_before_enable=verified new_login=verified drain=verified
PHANTOWD_RC0_STATE_UNMOUNTED phase=smb-server
reboot: Restarting system
EOF
cat > "$smb/rc0-management.smb-client.log" <<'EOF'
VFS: Mounted root (ext2 filesystem) readonly on device 8:0.
PHANTOWD_RC0_SMB_RESTORED_ACL read=verified denied=verified
PHANTOWD_RC0_SMB_RESTORED_DEFAULT_ACL new_file=verified read=verified denied=verified
PHANTOWD_RC0_SMB_DISABLED_CLIENT previous_password=refused replacement_password=refused peer=authenticated peer_file=verified
PHANTOWD_RC0_SMB_ROTATION_CLIENT old_password=refused new_password=authenticated prior_file=verified acl=retained
PHANTOWD_RC0_SAMBA_OWNED_LOGOFF_CLIENT original_peer_read=verified fresh_writer_login=verified
PHANTOWD_RC0_SAMBA_MANAGED_DISABLE_CLIENT original_peer_read=verified fresh_writer_login=refused
PHANTOWD_RC0_SMB_REVIEW_DISABLE_CLIENT recovered_peer_login=refused
PHANTOWD_RC0_SMB_REVIEW_PASSWORD_CLIENT previous=refused replacement=authenticated original_file=verified
PHANTOWD_RC0_SMB_CLIENT read=verified write=verified authenticated=verified new_connection=dropped fenced_read=verified
reboot: Restarting system
EOF
hash_smb() (
    cd "$smb"
    sha256sum rc0-management.smb-server.log rc0-management.smb-client.log source.txt SHA256SUMS > evidence.sha256
)
hash_smb
run_receipt --verify-smb "$smb" "$full_receipt" 123456789 2 one > "$temporary/receipt"
grep -Fx 'Verified RC0 smb evidence for run 123456789 attempt 2 lane one' "$temporary/receipt" >/dev/null
expect_no_receipt --verify-smb "$smb" "$full_receipt" 123456789 2 two
expect_no_receipt --verify-smb "$smb" "$full_receipt" 123456789 3 one
smb_server="$smb/rc0-management.smb-server.log"
cp "$smb_server" "$temporary/smb-server-good"
sed '/^PHANTOWD_RC0_SAMBA_STATE_DIAGNOSTICS /d' "$temporary/smb-server-good" > "$smb_server"
hash_smb
expect_no_receipt --verify-smb "$smb" "$full_receipt" 123456789 2 one
awk '{ print } /^PHANTOWD_RC0_SAMBA_STATE_DIAGNOSTICS / { print $1 " invalid" }' \
    "$temporary/smb-server-good" > "$smb_server"
hash_smb
expect_no_receipt --verify-smb "$smb" "$full_receipt" 123456789 2 one
cp "$temporary/smb-server-good" "$smb_server"
hash_smb
smb_client="$smb/rc0-management.smb-client.log"
cp "$smb_client" "$temporary/smb-client-good"
sed '/^PHANTOWD_RC0_SMB_ROTATION_CLIENT /d' "$temporary/smb-client-good" > "$smb_client"
expect_no_receipt --verify-smb "$smb" "$full_receipt" 123456789 2 one
hash_smb
expect_no_receipt --verify-smb "$smb" "$full_receipt" 123456789 2 one
awk '
    /^PHANTOWD_RC0_SMB_ROTATION_CLIENT / { rotation=$0; next }
    { print }
    /^PHANTOWD_RC0_SMB_CLIENT / { print rotation }
' "$temporary/smb-client-good" > "$smb_client"
hash_smb
expect_no_receipt --verify-smb "$smb" "$full_receipt" 123456789 2 one
sed 's/(ext2 filesystem)/(squashfs filesystem)/' "$temporary/smb-client-good" > "$smb_client"
hash_smb
expect_no_receipt --verify-smb "$smb" "$full_receipt" 123456789 2 one

cp "$temporary/smb-client-good" "$smb_client"
expect_no_receipt --verify-smb-with-read-only "$smb" "$full_receipt" 123456789 2 one
smb_read_only_server="$smb/rc0-management.smb-storage-read-only-server.log"
cat > "$smb_read_only_server" <<'EOF'
VFS: Mounted root (ext2 filesystem) readonly on device 8:0.
PHANTOWD_RC0_SMB_ENROLLMENT cli=verified early_enable=refused replacement=refused live_state=refused
PHANTOWD_RC0_STORAGE_REVIEW service=smb reason=storage_unverified
PHANTOWD_RC0_SMB_STORAGE_READ_ONLY_SERVER boot=init approved_source=read-only same_mount=verified original_bind=writable leader=settled ingress=quarantined source_writable=review data=preserved https=preserved
reboot: Restarting system
EOF
cat > "$smb/rc0-management.smb-storage-read-only-client.log" <<'EOF'
VFS: Mounted root (ext2 filesystem) readonly on device 8:0.
PHANTOWD_RC0_SMB_LOSS_CLIENT read=verified write=verified new_connection=dropped
reboot: Restarting system
EOF
hash_smb_with_read_only() (
    cd "$smb"
    sha256sum rc0-management.smb-server.log rc0-management.smb-client.log \
        rc0-management.smb-storage-read-only-server.log rc0-management.smb-storage-read-only-client.log \
        source.txt SHA256SUMS > evidence.sha256
)
hash_smb_with_read_only
run_receipt --verify-smb-with-read-only "$smb" "$full_receipt" 123456789 2 one > "$temporary/receipt"
grep -Fx 'Verified RC0 smb-with-read-only evidence for run 123456789 attempt 2 lane one' "$temporary/receipt" >/dev/null
cp "$smb_read_only_server" "$temporary/smb-read-only-server-good"
sed 's/same_mount=verified/same_mount=unknown/' "$temporary/smb-read-only-server-good" > "$smb_read_only_server"
hash_smb_with_read_only
expect_no_receipt --verify-smb-with-read-only "$smb" "$full_receipt" 123456789 2 one
iscsi="$temporary/iscsi"
mkdir "$iscsi"
cp "$rc0_a/source.txt" "$rc0_a/rc0-armv5/SHA256SUMS" "$iscsi/"
iscsi_server="$iscsi/rc0-management.iscsi-server.log"
iscsi_client="$iscsi/rc0-management.iscsi-client.log"
cat > "$iscsi_server" <<'EOF'
VFS: Mounted root (ext2 filesystem) readonly on device 8:0.
PHANTOWD_RC0_ISCSI_SERVER boot=init storage=approved chap=retained busy_stop=refused https=preserved write=verified release=verified
PHANTOWD_RC0_ISCSI_RESTORE_SERVER backup=unchanged restored_checkpoints=retained protocol_writes=verified extents=verified
PHANTOWD_RC0_ISCSI_ROTATION_STAGE approved=published original_inode=retained intent=preserved retry=verified
PHANTOWD_RC0_ISCSI_ROTATION_RECOVERY pre_rename=refused mismatch=refused pending=refused published_inode=retained retry=verified
PHANTOWD_RC0_ISCSI_ROTATION live=refused old_grant=refused stale=refused intent=retained retry=verified revision=2 original_luns=verified
PHANTOWD_RC0_STATE_UNMOUNTED phase=iscsi-server
reboot: Restarting system
EOF
cat > "$iscsi_client" <<'EOF'
VFS: Mounted root (ext2 filesystem) readonly on device 8:0.
PHANTOWD_RC0_ISCSI_ROTATION_CLIENT old_chap=refused new_chap=authenticated prior_blocks=verified logout=verified
PHANTOWD_LIO_NETWORK_CLIENT unlisted=dropped chap=verified new_fenced=dropped original_io=verified logout=verified
PHANTOWD_RC0_ISCSI_RESTORE_CLIENT lun_0=read lun_7=read before_write=true
reboot: Restarting system
EOF
hash_iscsi() (
    cd "$iscsi"
    sha256sum rc0-management.iscsi-server.log rc0-management.iscsi-client.log source.txt SHA256SUMS > evidence.sha256
)
hash_iscsi
run_receipt --verify-iscsi "$iscsi" "$full_receipt" 123456789 2 one > "$temporary/receipt"
grep -Fx 'Verified RC0 iscsi evidence for run 123456789 attempt 2 lane one' "$temporary/receipt" >/dev/null
expect_no_receipt --verify-iscsi "$iscsi" "$full_receipt" 123456789 2 two
expect_no_receipt --verify-iscsi "$iscsi" "$full_receipt" 123456789 3 one
cp "$iscsi_server" "$temporary/iscsi-server-good"
cp "$iscsi_client" "$temporary/iscsi-client-good"
sed 's/prior_blocks=verified/prior_blocks=unknown/' "$temporary/iscsi-client-good" > "$iscsi_client"
expect_no_receipt --verify-iscsi "$iscsi" "$full_receipt" 123456789 2 one
hash_iscsi
expect_no_receipt --verify-iscsi "$iscsi" "$full_receipt" 123456789 2 one
cp "$temporary/iscsi-client-good" "$iscsi_client"
awk '
    /^PHANTOWD_RC0_ISCSI_ROTATION_STAGE / { stage=$0; next }
    { print }
    /^PHANTOWD_RC0_ISCSI_ROTATION_RECOVERY / { print stage }
' "$temporary/iscsi-server-good" > "$iscsi_server"
hash_iscsi
expect_no_receipt --verify-iscsi "$iscsi" "$full_receipt" 123456789 2 one
awk '1; /^PHANTOWD_RC0_ISCSI_ROTATION_STAGE / { sub(/approved=published/, "approved=unknown"); print }' \
    "$temporary/iscsi-server-good" > "$iscsi_server"
hash_iscsi
expect_no_receipt --verify-iscsi "$iscsi" "$full_receipt" 123456789 2 one
trial="$temporary/trial"
mkdir "$trial"
cp "$rc0_a/source.txt" "$rc0_a/rc0-armv5/SHA256SUMS" "$trial/"
cat > "$trial/rc0-update-trial.log" <<'LOG'
PHANTOWD_UPDATE_TRIAL_EXT4 status=verified short_write=verified enospc=verified intent=verified diagnostic=verified normal_unmount=true
PHANTOWD_UPDATE_TRIAL_BOOT_SEED persisted=boot-observed reset=awaited
PHANTOWD_UPDATE_TRIAL_GUEST_RESET kill=SIGKILL same_ext4=true
PHANTOWD_UPDATE_TRIAL_BOOT_REOPEN original_boot=retained replay=refused review=boot-mismatch fallback=confirmed normal_unmount=true
PHANTOWD_REVISIONSTORE_MEDIA_COMPLETE base_unchanged=true authority=false scope=qemu-only
LOG
write_trial_checksums() (
    cd "$trial"
    sha256sum rc0-update-trial.log source.txt SHA256SUMS > evidence.sha256
)
write_trial_checksums
run_receipt --verify-trial "$trial" "$full_receipt" 123456789 2 one > "$temporary/receipt"
grep -Fx 'Verified RC0 update-trial evidence for run 123456789 attempt 2 lane one' "$temporary/receipt" >/dev/null
expect_no_receipt --verify-trial "$trial" "$full_receipt" 123456789 2 two
expect_no_receipt --verify-trial "$trial" "$full_receipt" 123456789 3 one
sed 's/^run_id=123456789$/run_id=123456790/' "$full_receipt" > "$temporary/other-run"
expect_no_receipt --verify-trial "$trial" "$temporary/other-run" 123456789 2 one
printf '\n' >> "$trial/SHA256SUMS"
write_trial_checksums
expect_no_receipt --verify-trial "$trial" "$full_receipt" 123456789 2 one
cp "$rc0_a/rc0-armv5/SHA256SUMS" "$trial/SHA256SUMS"
cp "$trial/rc0-update-trial.log" "$temporary/trial-log"
printf 'changed log\n' >> "$trial/rc0-update-trial.log"
expect_no_receipt --verify-trial "$trial" "$full_receipt" 123456789 2 one
grep -F 'update-trial evidence checksums differ' "$temporary/receipt-error" >/dev/null
sed '/^PHANTOWD_UPDATE_TRIAL_GUEST_RESET /d' "$temporary/trial-log" > "$trial/rc0-update-trial.log"
write_trial_checksums
expect_no_receipt --verify-trial "$trial" "$full_receipt" 123456789 2 one
grep -F 'update-trial evidence lacks ordered completion markers' "$temporary/receipt-error" >/dev/null
{
    printf '%s\n' '--- FAIL: TestTrialAfterGuestResetRetainsOriginalBoot (0.01s)'
    cat "$temporary/trial-log"
} > "$trial/rc0-update-trial.log"
write_trial_checksums
expect_no_receipt --verify-trial "$trial" "$full_receipt" 123456789 2 one
cp "$temporary/trial-log" "$trial/rc0-update-trial.log"
write_trial_checksums
run_receipt --verify-trial "$trial" "$full_receipt" 123456789 2 one >/dev/null
expect_no_receipt --verify-trial-post-reboot "$trial" "$full_receipt" 123456789 2 one
audit='PHANTOWD_UPDATE_TRIAL_BOOT_AUDIT fallback=retained current_boot=different review=required normal_unmount=true'
awk -v audit="$audit" '/^PHANTOWD_REVISIONSTORE_MEDIA_COMPLETE / { print audit } { print }' \
    "$temporary/trial-log" > "$temporary/audited-trial-log"
cp "$temporary/audited-trial-log" "$trial/rc0-update-trial.log"
write_trial_checksums
run_receipt --verify-trial-post-reboot "$trial" "$full_receipt" 123456789 2 one >/dev/null
sed 's/current_boot=different/current_boot=same/' "$temporary/audited-trial-log" > "$trial/rc0-update-trial.log"
write_trial_checksums
expect_no_receipt --verify-trial-post-reboot "$trial" "$full_receipt" 123456789 2 one
{
    printf '%s\n' "$audit"
    cat "$temporary/audited-trial-log"
} > "$trial/rc0-update-trial.log"
write_trial_checksums
expect_no_receipt --verify-trial-post-reboot "$trial" "$full_receipt" 123456789 2 one
reader='    journal_reboot_qemu_linux_test.go:97: Unobserved candidate: fallback reader verified the preparation format before trial staging.'
preparation='    journal_reboot_qemu_linux_test.go:135: Unobserved candidate: review distinguished the running preparation boot from an unrecorded candidate.'
fallback='    journal_reboot_qemu_linux_test.go:216: Unobserved candidate: fallback confirmed on a distinct boot after rejecting stale health.'
readonly='    journal_reboot_qemu_linux_test.go:254: Unobserved candidate: read-only reboot preserved the fallback confirmation and required review.'
awk -v reader="$reader" -v preparation="$preparation" -v fallback="$fallback" -v readonly="$readonly" '
    /^PHANTOWD_UPDATE_TRIAL_BOOT_SEED / { print reader; print preparation }
    /^PHANTOWD_UPDATE_TRIAL_BOOT_REOPEN / { print fallback }
    /^PHANTOWD_UPDATE_TRIAL_BOOT_AUDIT / { print readonly }
    { print }
' "$temporary/audited-trial-log" > "$temporary/preparation-trial-log"
sed 's/$/\r/' "$temporary/preparation-trial-log" > "$trial/rc0-update-trial.log"
write_trial_checksums
run_receipt --verify-trial-preparation-boot "$trial" "$full_receipt" 123456789 2 one >/dev/null
for marker in 'fallback reader verified' 'review distinguished' 'fallback confirmed on' 'read-only reboot'; do
    awk -v marker="$marker" 'index($0, marker) == 0' "$temporary/preparation-trial-log" > "$trial/rc0-update-trial.log"
    write_trial_checksums
    expect_no_receipt --verify-trial-preparation-boot "$trial" "$full_receipt" 123456789 2 one
done
for marker in "$reader" "$preparation" "$fallback" "$readonly"; do
    {
        printf '%s\n' "$marker"
        cat "$temporary/preparation-trial-log"
    } > "$trial/rc0-update-trial.log"
    write_trial_checksums
    expect_no_receipt --verify-trial-preparation-boot "$trial" "$full_receipt" 123456789 2 one
done
deadline='    journal_reboot_qemu_linux_test.go:225: Unobserved candidate: the later kernel recorded deadline review without a candidate boot.'
awk -v deadline="$deadline" '/Unobserved candidate: fallback confirmed on/ { print deadline } { print }' \
    "$temporary/preparation-trial-log" > "$temporary/deadline-trial-log"
cp "$temporary/deadline-trial-log" "$trial/rc0-update-trial.log"
write_trial_checksums
run_receipt --verify-trial-first-boot-deadline "$trial" "$full_receipt" 123456789 2 one >/dev/null
for input in "$temporary/preparation-trial-log" "$temporary/deadline-trial-log"; do
    {
        printf '%s\n' "$deadline"
        cat "$input"
    } > "$trial/rc0-update-trial.log"
    write_trial_checksums
    expect_no_receipt --verify-trial-first-boot-deadline "$trial" "$full_receipt" 123456789 2 one
done
cp "$temporary/preparation-trial-log" "$trial/rc0-update-trial.log"
write_trial_checksums
expect_no_receipt --verify-trial-first-boot-deadline "$trial" "$full_receipt" 123456789 2 one
cp "$temporary/deadline-trial-log" "$trial/rc0-update-trial.log"
write_trial_checksums
expect_no_receipt --verify-trial-fallback-approval "$trial" "$full_receipt" 123456789 2 one
awk '
    /Unobserved candidate: the later kernel/ {
        print "    journal_reboot_qemu_linux_test.go:208: Fallback publication interrupted after rename retained its intent and withheld confirmation."
        print "    journal_reboot_qemu_linux_test.go:209: Fallback publication recovered from an independent receipt and fresh readiness on the same boot."
    }
    /Unobserved candidate: read-only reboot/ {
        print "    journal_reboot_qemu_linux_test.go:263: Read-only reboot retained the interrupted fallback publication and still refused confirmation."
        print "    journal_reboot_qemu_linux_test.go:281: A new boot could not reuse the previous fallback publication receipt."
    }
    { print }
' "$temporary/deadline-trial-log" > "$temporary/approved-trial-log"
cp "$temporary/approved-trial-log" "$trial/rc0-update-trial.log"
write_trial_checksums
run_receipt --verify-trial-fallback-approval "$trial" "$full_receipt" 123456789 2 one >/dev/null
for marker in 'interrupted after rename' 'from an independent receipt' 'retained the interrupted fallback' 'could not reuse'; do
    awk -v marker="$marker" 'index($0, marker) == 0' "$temporary/approved-trial-log" > "$trial/rc0-update-trial.log"
    write_trial_checksums
    expect_no_receipt --verify-trial-fallback-approval "$trial" "$full_receipt" 123456789 2 one
    grep -F 'update-trial evidence lacks ordered completion markers' "$temporary/receipt-error" >/dev/null
done
awk '
    BEGIN { root = "VFS: Mounted root (squashfs filesystem) readonly on device 8:0." }
    /^PHANTOWD_UPDATE_TRIAL_EXT4 / { print root; print; print root; next }
    /^PHANTOWD_UPDATE_TRIAL_(GUEST_RESET |BOOT_REOPEN )/ { print; print root; next }
    1
' "$temporary/approved-trial-log" > "$temporary/native-fallback-trial-log"
trial_checker="$script_dir/tests/verify-rc0-update-trial-log.awk"
awk -v mode=verify-native-trial-native-fallback-approval -f "$trial_checker" "$temporary/native-fallback-trial-log"
awk '/^VFS: Mounted root / && ++roots > 2 { sub(/squashfs filesystem/, "ext2 filesystem") } 1' \
    "$temporary/native-fallback-trial-log" > "$temporary/ext2-fallback-trial-log"
awk -v mode=verify-native-trial-fallback-approval -f "$trial_checker" "$temporary/ext2-fallback-trial-log"
if awk -v mode=verify-native-trial-native-fallback-approval -f "$trial_checker" "$temporary/ext2-fallback-trial-log"; then
    echo 'Native fallback accepted an ext2 fallback boot' >&2
    exit 1
fi
awk '/^VFS: Mounted root / && ++roots == 4 { next } 1' "$temporary/native-fallback-trial-log" > "$temporary/missing-fallback-audit-log"
if awk -v mode=verify-native-trial-native-fallback-approval -f "$trial_checker" "$temporary/missing-fallback-audit-log"; then
    echo 'Native fallback accepted a missing audit boot' >&2
    exit 1
fi
cp "$temporary/trial-log" "$trial/rc0-update-trial.log"
write_trial_checksums
network="$temporary/network-trial"
mkdir "$network"
cp "$trial/source.txt" "$trial/SHA256SUMS" "$network/"
cat > "$temporary/network-trial.log" <<'LOG'
PHANTOWD_NETWORK_TRIAL_MEDIA_PREPARED phase=prepare synthetic_ext4=true
--- PASS: TestNetworkTrialAcrossGuestBoots (0.01s)
PASS
PHANTOWD_NETWORK_TRIAL_MEDIA_DONE phase=prepare evidence=previous_pending,interrupted_confirmation normal_unmount=true
reboot: Restarting system
PHANTOWD_NETWORK_TRIAL_MEDIA_PREPARED phase=recover synthetic_ext4=true
PHANTOWD_NETWORK_TRIAL_KERNEL_REPLAY port=reindexed original=retained unconfirmed=absent confirmed=permanent
--- PASS: TestNetworkTrialAcrossGuestBoots (0.01s)
PASS
PHANTOWD_NETWORK_TRIAL_MEDIA_DONE phase=recover evidence=previous_selected,replay_withheld normal_unmount=true
reboot: Restarting system
PHANTOWD_REVISIONSTORE_MEDIA_COMPLETE base_unchanged=true authority=false scope=qemu-only
LOG
write_network_checksums() (
    cd "$network"
    sha256sum rc0-network-trial.log source.txt SHA256SUMS > evidence.sha256
)
sed 's/$/\r/' "$temporary/network-trial.log" > "$network/rc0-network-trial.log"
write_network_checksums
run_receipt --verify-network-trial "$network" "$full_receipt" 123456789 2 one > "$temporary/receipt"
grep -Fx 'Verified RC0 network-trial evidence for run 123456789 attempt 2 lane one' "$temporary/receipt" >/dev/null
expect_no_receipt --verify-network-trial "$network" "$full_receipt" 123456789 2 two
expect_no_receipt --verify-network-trial "$network" "$temporary/other-run" 123456789 2 one
cp "$temporary/network-trial.log" "$network/rc0-network-trial.log"
expect_no_receipt --verify-network-trial "$network" "$full_receipt" 123456789 2 one
for edit in '5d' '/^PHANTOWD_NETWORK_TRIAL_KERNEL_REPLAY /d' '11d' '12d' \
    '8s/PASS/SKIP/' '10s/replay_withheld/replay_applied/' '12s/base_unchanged=true/base_unchanged=false/'; do
    sed "$edit" "$temporary/network-trial.log" > "$network/rc0-network-trial.log"
    write_network_checksums
    expect_no_receipt --verify-network-trial "$network" "$full_receipt" 123456789 2 one
    grep -F 'network-trial evidence lacks ordered preparation, recovery, unmount and reboot markers' \
        "$temporary/receipt-error" >/dev/null
done
mixed="$temporary/mixed"
mkdir "$mixed"
cp "$trial/source.txt" "$trial/SHA256SUMS" "$mixed/"
cat > "$mixed/rc0-management.mixed-server.log" <<'LOG'
PHANTOWD_RC0_MIXED_LISTENING scope=qemu-armv5
PHANTOWD_RC0_MIXED_DRAIN nfs=unmounted smb=disconnected iscsi=busy stop=pending https=preserved logout=verified retry=stopped
PHANTOWD_RC0_MIXED_OBSERVATION scope=qemu-armv5 init_us=100 transfer_window_us=200 system_request_us=50 memory_total_bytes=1000 memory_before_bytes=900 memory_round1_bytes=800 memory_round2_bytes=850 cpu_active_ticks=80 cpu_total_ticks=100
PHANTOWD_RC0_MIXED_ROUNDS count=2 management_each_round=true original_backings=verified
PHANTOWD_RC0_MIXED_SERVER boot=normal https=authenticated admitted=smb,nfs,iscsi writes=verified stop_without_drain=refused release=verified
PHANTOWD_RC0_STATE_UNMOUNTED phase=mixed-server
reboot: Restarting system
LOG
cat > "$mixed/rc0-management.mixed-client.log" <<'LOG'
PHANTOWD_RC0_MIXED_CLIENT sessions=concurrent nfs=fsynced smb=readback iscsi=readback disconnect=verified
reboot: Restarting system
LOG
write_mixed_observation() {
    python3 -B "$script_dir/qemu-rc0-pair.py" --mixed-evidence \
        "$mixed/rc0-management.mixed-server.log" "$mixed/rc0-management.mixed-client.log" \
        "$mixed/source.txt" "$mixed/SHA256SUMS" > "$mixed/rc0-mixed-resource.json"
}
write_mixed_observation
run_receipt --verify-mixed "$mixed" "$full_receipt" 123456789 2 one > "$temporary/receipt"
grep -Fx 'Verified RC0 mixed-load evidence for run 123456789 attempt 2 lane one' "$temporary/receipt" >/dev/null
mixed_server="$mixed/rc0-management.mixed-server.log"
cp "$mixed_server" "$temporary/mixed-server-complete.log"
sed '/^PHANTOWD_RC0_MIXED_DRAIN /d' "$temporary/mixed-server-complete.log" > "$mixed_server"
if write_mixed_observation 2> "$temporary/mixed-error"; then
    echo 'Mixed evidence must include the verified drain' >&2
    exit 1
fi
grep -Fx 'RC0 mixed server fixture failed' "$temporary/mixed-error" >/dev/null
cp "$temporary/mixed-server-complete.log" "$mixed_server"
write_mixed_observation
expect_no_receipt --verify-mixed "$mixed" "$full_receipt" 123456789 2 two
expect_no_receipt --verify-mixed "$mixed" "$full_receipt" 123456789 3 one
expect_no_receipt --verify-mixed "$mixed" "$temporary/other-run" 123456789 2 one
sed 's/bytes": 900/bytes": 901/' "$mixed/rc0-mixed-resource.json" > "$temporary/modified-resource.json"
mv "$temporary/modified-resource.json" "$mixed/rc0-mixed-resource.json"
expect_no_receipt --verify-mixed "$mixed" "$full_receipt" 123456789 2 one
write_mixed_observation
mv "$mixed/rc0-management.mixed-client.log" "$temporary/mixed-client.log"
ln -s "$temporary/mixed-client.log" "$mixed/rc0-management.mixed-client.log"
expect_no_receipt --verify-mixed "$mixed" "$full_receipt" 123456789 2 one
rm "$mixed/rc0-management.mixed-client.log"
printf '%s\n' 'reboot: Restarting system' > "$mixed/rc0-management.mixed-client.log"
expect_no_receipt --verify-mixed "$mixed" "$full_receipt" 123456789 2 one
mv "$temporary/mixed-client.log" "$mixed/rc0-management.mixed-client.log"
sed '1s/^[0-9a-f]/z/' "$rc0_a/rc0-armv5/SHA256SUMS" > "$mixed/SHA256SUMS"
write_mixed_observation
expect_no_receipt --verify-mixed "$mixed" "$full_receipt" 123456789 2 one
cp "$rc0_a/rc0-armv5/SHA256SUMS" "$mixed/SHA256SUMS"
write_mixed_observation
run_receipt --verify-mixed "$mixed" "$full_receipt" 123456789 2 one >/dev/null
cooling="$temporary/cooling"
mkdir "$cooling"
cp "$trial/source.txt" "$trial/SHA256SUMS" "$cooling/"
{
    printf '%s\r\n' \
        'PHANTOWD_RC0_UPDATE_TRIAL_STATUS absent=unavailable empty=no_trial retained_intent=review_required https=authenticated' \
        'PHANTOWD_RC0_UNRECORDED_CANDIDATE https=authenticated state=review_required journal=unchanged' \
        'PHANTOWD_RC0_COOLING_HOLD smb=held nfs=held iscsi=held storage=unbound https=authenticated policy=unchanged' \
        'PHANTOWD_RC0_COOLING_LISTENERS before=none tcp4=https-loopback-only tcp6=none udp4=none udp6=none after=none' \
        'PHANTOWD_RC0_STATE_UNMOUNTED phase=cooling-hold' \
        '[   12.000000] reboot: Restarting system'
} > "$temporary/cooling-log"
cooling_log="$cooling/rc0-management.cooling-hold.log"
cp "$temporary/cooling-log" "$cooling_log"
write_cooling_checksums() (
    cd "$cooling"
    sha256sum rc0-management.cooling-hold.log source.txt SHA256SUMS > evidence.sha256
)
write_cooling_checksums
run_receipt --verify-cooling-hold "$cooling" "$full_receipt" 123456789 2 one > "$temporary/receipt"
grep -Fx 'Verified RC0 cooling-hold evidence for run 123456789 attempt 2 lane one' "$temporary/receipt" >/dev/null
expect_no_receipt --verify-cooling-hold "$cooling" "$full_receipt" 123456789 2 two
expect_no_receipt --verify-cooling-hold "$cooling" "$temporary/other-run" 123456789 2 one
printf 'changed log\n' >> "$cooling_log"
expect_no_receipt --verify-cooling-hold "$cooling" "$full_receipt" 123456789 2 one
for bad_log in missing unrecorded reordered failed; do
    case "$bad_log" in
        unrecorded)
            sed '/^PHANTOWD_RC0_UNRECORDED_CANDIDATE /d' "$temporary/cooling-log" > "$cooling_log" ;;
        missing)
            sed '/^PHANTOWD_RC0_STATE_UNMOUNTED /d' "$temporary/cooling-log" > "$cooling_log" ;;
        reordered)
            { tail -n 1 "$temporary/cooling-log"; sed '$d' "$temporary/cooling-log"; } > "$cooling_log" ;;
        failed)
            cat "$temporary/cooling-log" > "$cooling_log"
            printf 'PHANTOWD_RC0_SUPERVISOR_FAILED\n' >> "$cooling_log" ;;
    esac
    write_cooling_checksums
    expect_no_receipt --verify-cooling-hold "$cooling" "$full_receipt" 123456789 2 one
    grep -F 'cooling-hold evidence lacks ordered' "$temporary/receipt-error" >/dev/null
done
cp "$temporary/cooling-log" "$cooling_log"
write_cooling_checksums
expect_no_receipt --verify-cooling-console "$cooling" "$full_receipt" 123456789 2 one
console='PHANTOWD_RC0_COOLING_CONSOLE qemu=observed unverified=observed sensor=not-applicable unprivileged=refused'
awk -v marker="$console" '/^PHANTOWD_RC0_COOLING_HOLD / { print marker "\r" } { print }' \
    "$temporary/cooling-log" > "$cooling_log"
write_cooling_checksums
run_receipt --verify-cooling-console "$cooling" "$full_receipt" 123456789 2 one > "$temporary/receipt"
grep -Fx 'Verified RC0 cooling-console evidence for run 123456789 attempt 2 lane one' "$temporary/receipt" >/dev/null
expect_no_receipt --verify-cooling-trial-history "$cooling" "$full_receipt" 123456789 2 one
cp "$cooling_log" "$temporary/cooling-console.log"
history='PHANTOWD_RC0_TRIAL_CONFIRMATION_HISTORY candidate=deadline_expired fallback_current=confirmed fallback_previous=review https=authenticated journal=unchanged'
awk -v marker="$history" '/^PHANTOWD_RC0_COOLING_CONSOLE / { print marker "\r" } { print }' \
    "$temporary/cooling-console.log" > "$temporary/cooling-trial-history.log"
cp "$temporary/cooling-trial-history.log" "$cooling_log"
write_cooling_checksums
run_receipt --verify-cooling-trial-history "$cooling" "$full_receipt" 123456789 2 one > "$temporary/receipt"
grep -Fx 'Verified RC0 cooling-trial-history evidence for run 123456789 attempt 2 lane one' "$temporary/receipt" >/dev/null
for edit in '3p' '3{h;d;};4G' '3s/fallback_previous=review/fallback_previous=confirmed/'; do
    sed "$edit" "$temporary/cooling-trial-history.log" > "$cooling_log"
    write_cooling_checksums
    expect_no_receipt --verify-cooling-trial-history "$cooling" "$full_receipt" 123456789 2 one
done
cp "$temporary/cooling-console.log" "$cooling_log"
printf '%s\r\n' "$console" >> "$cooling_log"
write_cooling_checksums
expect_no_receipt --verify-cooling-console "$cooling" "$full_receipt" 123456789 2 one
grep -F 'cooling-console evidence lacks ordered' "$temporary/receipt-error" >/dev/null
runtime="$temporary/cooling-runtime"
mkdir "$runtime"
cp "$trial/source.txt" "$trial/SHA256SUMS" "$runtime/"
runtime_server=rc0-management.mixed-cooling-loss-server.log
runtime_client=rc0-management.mixed-cooling-loss-client.log
ext2='VFS: Mounted root (ext2 filesystem) readonly on device 8:0.'
printf '%s\r\n' "$ext2" \
    'PHANTOWD_RC0_MIXED_LISTENING scope=qemu-armv5' \
    'PHANTOWD_RC0_MIXED_COOLING_SERVER admitted=smb,nfs,iscsi runtime_loss=latched model_restored=verified ingress=quarantined data=preserved https=authenticated' \
    'reboot: Restarting system' > "$temporary/cooling-server.log"
printf '%s\n' "$ext2" \
    'PHANTOWD_RC0_MIXED_COOLING_CLIENT sessions=held original_writes=verified smb_new=dropped nfs_new=dropped nfs_mounted_io=blocked iscsi_new=dropped' \
    '[   12.000000] reboot: Restarting system' > "$temporary/cooling-client.log"
write_runtime_checksums() (
    cd "$runtime"
    sha256sum "$runtime_server" "$runtime_client" source.txt SHA256SUMS > evidence.sha256
)
cp "$temporary/cooling-server.log" "$runtime/$runtime_server"
cp "$temporary/cooling-client.log" "$runtime/$runtime_client"
write_runtime_checksums
run_receipt --verify-cooling-runtime "$runtime" "$full_receipt" 123456789 2 one > "$temporary/receipt"
grep -Fx 'Verified RC0 cooling-runtime evidence for run 123456789 attempt 2 lane one' "$temporary/receipt" >/dev/null
expect_no_receipt --verify-cooling-runtime-iscsi "$runtime" "$full_receipt" 123456789 2 one
cooling_read='PHANTOWD_RC0_MIXED_COOLING_ISCSI_READ session=original request=sent result=timeout reconnect=disabled'
awk -v marker="$cooling_read" 'NR == 2 { print marker } 1' "$temporary/cooling-client.log" > "$runtime/$runtime_client"
write_runtime_checksums
run_receipt --verify-cooling-runtime-iscsi "$runtime" "$full_receipt" 123456789 2 one > "$temporary/receipt"
grep -Fx 'Verified RC0 cooling-runtime-iscsi evidence for run 123456789 attempt 2 lane one' "$temporary/receipt" >/dev/null
for edit in '2p' '2{h;d;};3G' '2s/result=timeout/result=success/'; do
    awk -v marker="$cooling_read" 'NR == 2 { print marker } 1' "$temporary/cooling-client.log" |
        sed "$edit" > "$runtime/$runtime_client"
    write_runtime_checksums
    expect_no_receipt --verify-cooling-runtime-iscsi "$runtime" "$full_receipt" 123456789 2 one
done
cp "$temporary/cooling-client.log" "$runtime/$runtime_client"
write_runtime_checksums
expect_no_receipt --verify-cooling-runtime "$runtime" "$full_receipt" 123456789 2 two
expect_no_receipt --verify-cooling-runtime "$runtime" "$full_receipt" 123456789 3 one
expect_no_receipt --verify-cooling-runtime "$runtime" "$temporary/other-run" 123456789 2 one
printf 'changed log\n' >> "$runtime/$runtime_client"
expect_no_receipt --verify-cooling-runtime "$runtime" "$full_receipt" 123456789 2 one
cp "$temporary/cooling-client.log" "$runtime/$runtime_client"
for edit in '1d' '3d' '3p' '2{h;d;};3G' '1s/ext2/squashfs/' '4a\PHANTOWD_RC0_SUPERVISOR_FAILED'; do
    sed "$edit" "$temporary/cooling-server.log" > "$runtime/$runtime_server"
    write_runtime_checksums
    expect_no_receipt --verify-cooling-runtime "$runtime" "$full_receipt" 123456789 2 one
done
cp "$temporary/cooling-server.log" "$runtime/$runtime_server"
cp "$temporary/cooling-server.log" "$runtime/$runtime_client"
write_runtime_checksums
expect_no_receipt --verify-cooling-runtime "$runtime" "$full_receipt" 123456789 2 one
mv "$runtime/$runtime_client" "$temporary/wrong-role.log"
ln -s "$temporary/cooling-client.log" "$runtime/$runtime_client"
write_runtime_checksums
expect_no_receipt --verify-cooling-runtime "$runtime" "$full_receipt" 123456789 2 one
rm "$runtime/$runtime_client"
cp "$temporary/cooling-client.log" "$runtime/$runtime_client"
sed '1s/^[0-9a-f]/z/' "$trial/SHA256SUMS" > "$runtime/SHA256SUMS"
write_runtime_checksums
expect_no_receipt --verify-cooling-runtime "$runtime" "$full_receipt" 123456789 2 one
cp "$trial/SHA256SUMS" "$runtime/SHA256SUMS"
run_receipt --lane-source 123456789 2 two > "$runtime/source.txt"
write_runtime_checksums
run_receipt --verify-cooling-runtime "$runtime" "$full_receipt" 123456789 2 two >/dev/null
storage="$temporary/storage-read-only"
mkdir "$storage"
cp "$trial/source.txt" "$trial/SHA256SUMS" "$storage/"
storage_server=rc0-management.mixed-storage-read-only-server.log
storage_client=rc0-management.mixed-storage-read-only-client.log
printf '%s\r\n' "$ext2" \
    'PHANTOWD_RC0_MIXED_LISTENING scope=qemu-armv5' \
    'PHANTOWD_RC0_MIXED_STORAGE_SERVER admitted=smb,nfs,iscsi source=read-only same_mount=verified original_bind=writable source_restored=review cooling=verified ingress=quarantined data=preserved https=authenticated' \
    'reboot: Restarting system' > "$storage/$storage_server"
printf '%s\n' "$ext2" \
    'PHANTOWD_RC0_MIXED_STORAGE_ISCSI_READ session=original request=sent result=timeout reconnect=disabled' \
    'PHANTOWD_RC0_MIXED_STORAGE_CLIENT sessions=held original_writes=verified smb_new=dropped nfs_new=dropped nfs_mounted_io=blocked iscsi_new=dropped' \
    'reboot: Restarting system' > "$temporary/storage-client.log"
write_storage_checksums() (
    cd "$storage"
    sha256sum "$storage_server" "$storage_client" source.txt SHA256SUMS > evidence.sha256
)
cp "$temporary/storage-client.log" "$storage/$storage_client"
write_storage_checksums
run_receipt --verify-storage-read-only "$storage" "$full_receipt" 123456789 2 one > "$temporary/receipt"
grep -Fx 'Verified RC0 storage-read-only evidence for run 123456789 attempt 2 lane one' "$temporary/receipt" >/dev/null
expect_no_receipt --verify-storage-read-only "$storage" "$full_receipt" 123456789 2 two
for edit in '2d' '2{h;d;};3G' '2s/result=timeout/result=success/'; do
    sed "$edit" "$temporary/storage-client.log" > "$storage/$storage_client"
    write_storage_checksums
    expect_no_receipt --verify-storage-read-only "$storage" "$full_receipt" 123456789 2 one
done
detach="$temporary/storage-detach"
mkdir "$detach"
cp "$trial/source.txt" "$trial/SHA256SUMS" "$detach/"
detach_server=rc0-management.mixed-disk-detach-server.log
detach_client=rc0-management.mixed-disk-detach-client.log
detach_checkpoints=rc0-management.mixed-disk-detach-checkpoints.txt
printf '%s\r\n' "$ext2" \
    'PHANTOWD_RC0_MIXED_LISTENING scope=qemu-armv5' \
    'PHANTOWD_RC0_FIXTURE_DISK_DETACHED device=absent mount_id=unchanged prior_io=synced' \
    'PHANTOWD_RC0_MIXED_DISK_SERVER admitted=smb,nfs,iscsi device=detached mounts=retained ingress=quarantined https=authenticated' \
    'reboot: Restarting system' > "$temporary/detach-server.log"
cp "$temporary/detach-server.log" "$detach/$detach_server"
printf '%s\n' "$ext2" \
    'PHANTOWD_RC0_MIXED_DISK_ISCSI_READ session=original request=sent result=timeout reconnect=disabled' \
    'PHANTOWD_RC0_MIXED_DISK_CLIENT sessions=held original_writes=verified smb_new=dropped nfs_new=dropped nfs_mounted_io=blocked iscsi_new=dropped' \
    'reboot: Restarting system' > "$detach/$detach_client"
python3 -B - <<'PYTHON' > "$temporary/detach-checkpoints.txt"
from hashlib import sha256

payload = b"RC0 concurrent transfer round-1\n"
for path, size, offset, content in (
        ("/documents/round-1", 32, 0, payload), ("/fixture-export/round-1", 32, 0, payload),
        ("/iscsi/first", 4096, 512, b"Z" * 512), ("/iscsi/second", 8192, 4096, b"W" * 4096)):
    print(sha256(content).hexdigest(), size, offset, len(content), path)
PYTHON
cp "$temporary/detach-checkpoints.txt" "$detach/$detach_checkpoints"
write_detach_checksums() (
    cd "$detach"
    sha256sum "$detach_server" "$detach_client" "$detach_checkpoints" source.txt SHA256SUMS > evidence.sha256
)
write_detach_checksums
run_receipt --verify-storage-detach "$detach" "$full_receipt" 123456789 2 one > "$temporary/receipt"
grep -Fx 'Verified RC0 storage-detach evidence for run 123456789 attempt 2 lane one' "$temporary/receipt" >/dev/null
expect_no_receipt --verify-storage-detach "$detach" "$full_receipt" 123456789 2 two
sed '3s/ 512 512 / 0 512 /' "$temporary/detach-checkpoints.txt" > "$detach/$detach_checkpoints"
write_detach_checksums
expect_no_receipt --verify-storage-detach "$detach" "$full_receipt" 123456789 2 one
printf '\n' >> "$temporary/detach-checkpoints.txt"
cp "$temporary/detach-checkpoints.txt" "$detach/$detach_checkpoints"
write_detach_checksums
expect_no_receipt --verify-storage-detach "$detach" "$full_receipt" 123456789 2 one
sed '$d' "$temporary/detach-checkpoints.txt" > "$detach/$detach_checkpoints"
sed '3d' "$temporary/detach-server.log" > "$detach/$detach_server"
write_detach_checksums
expect_no_receipt --verify-storage-detach "$detach" "$full_receipt" 123456789 2 one
registry="$temporary/volume-registry"
mkdir "$registry"
cp "$trial/source.txt" "$trial/SHA256SUMS" "$registry/"
registry_seed=rc0-management.registry-seed.log
registry_reopen=rc0-management.registry-reopen.log
registry_uuid=11111111-2222-3333-4444-555555555555
state_boot_log() (
    phase=$1
    shift
    printf '%s\r\n' \
        'VFS: Mounted root (ext2 filesystem) readonly on device 8:0.' \
        "EXT4-fs (sdb): mounted filesystem $registry_uuid r/w with ordered data mode. Quota mode: disabled." \
        "$@" "EXT4-fs (sdb): unmounting filesystem $registry_uuid." \
        "PHANTOWD_RC0_STATE_UNMOUNTED phase=$phase" 'reboot: Restarting system'
)
state_boot_log registry-seed \
    'PHANTOWD_RC0_REGISTRY_SEED original=bound second=unclaimed live_commit=refused live_review=refused stage_review=verified pending=retained stage_and_intent=preserved base_boot=verified append=published intent=retained revision=2' \
    > "$temporary/registry-seed.log"
state_boot_log registry-reopen \
    'PHANTOWD_RC0_REGISTRY_REOPEN retained_evidence=verified intent_review=verified interrupted_boot=refused same_file=refused stale_grant=refused incomplete_grant=refused wrong_uuid=refused publication=confirmed inode=retained original=bound second=bound data=verified https=verified revision=2' \
    > "$temporary/registry-reopen.log"
cp "$temporary/registry-seed.log" "$registry/$registry_seed"
cp "$temporary/registry-reopen.log" "$registry/$registry_reopen"
seal_registry() (
    cd "$registry"
    sha256sum "$registry_seed" "$registry_reopen" source.txt SHA256SUMS > evidence.sha256
)
seal_registry
run_receipt --verify-volume-registry "$registry" "$full_receipt" 123456789 2 one > "$temporary/receipt"
grep -Fx 'Verified RC0 volume-registry evidence for run 123456789 attempt 2 lane one' "$temporary/receipt" >/dev/null
expect_no_receipt --verify-volume-registry "$registry" "$full_receipt" 123456789 2 two
expect_no_receipt --verify-volume-registry "$registry" "$temporary/other-run" 123456789 2 one
sed 's/https=verified/https=skipped/' "$temporary/registry-reopen.log" > "$registry/$registry_reopen"
expect_no_receipt --verify-volume-registry "$registry" "$full_receipt" 123456789 2 one
grep -F 'volume-registry evidence checksums differ' "$temporary/receipt-error" >/dev/null
awk '/^EXT4-fs \(sdb\): unmounting/ { kernel = $0; next }
    /^PHANTOWD_RC0_STATE_UNMOUNTED / { print; print kernel; next }
    1' "$temporary/registry-reopen.log" > "$registry/$registry_reopen"
seal_registry
run_receipt --verify-volume-registry "$registry" "$full_receipt" 123456789 2 one >/dev/null
for edit in "s/$registry_uuid/22222222-3333-4444-5555-666666666666/g" 's/r\/w/ro/' \
    '/^EXT4-fs (sdb): unmounting/d' '/^PHANTOWD_RC0_STATE_UNMOUNTED /d' \
    '/^EXT4-fs (sdb): unmounting/p' '/^PHANTOWD_RC0_STATE_UNMOUNTED /p' \
    's/intent_review=verified/intent_review=unknown/'
do
    sed "$edit" "$temporary/registry-reopen.log" > "$registry/$registry_reopen"
    seal_registry
    expect_no_receipt --verify-volume-registry "$registry" "$full_receipt" 123456789 2 one
    grep -F 'volume-registry evidence lacks ordered recovery on the same state disk' "$temporary/receipt-error" >/dev/null
done
awk '/^EXT4-fs \(sdb\): unmounting/ { kernel = $0; next } 1
    END { print kernel }' "$temporary/registry-reopen.log" > "$registry/$registry_reopen"
seal_registry
expect_no_receipt --verify-volume-registry "$registry" "$full_receipt" 123456789 2 one
grep -F 'volume-registry evidence lacks ordered recovery on the same state disk' "$temporary/receipt-error" >/dev/null
malformed_uuid=1111111-2222-3333-4444-5555555555555
sed "s/$registry_uuid/$malformed_uuid/g" "$temporary/registry-seed.log" > "$registry/$registry_seed"
sed "s/$registry_uuid/$malformed_uuid/g" "$temporary/registry-reopen.log" > "$registry/$registry_reopen"
seal_registry
expect_no_receipt --verify-volume-registry "$registry" "$full_receipt" 123456789 2 one
grep -F 'volume-registry evidence lacks ordered recovery on the same state disk' "$temporary/receipt-error" >/dev/null
cp "$temporary/registry-seed.log" "$registry/$registry_seed"
cp "$temporary/registry-reopen.log" "$registry/$registry_reopen"
run_receipt --lane-source 123456789 2 two > "$registry/source.txt"
seal_registry
run_receipt --verify-volume-registry "$registry" "$full_receipt" 123456789 2 two >/dev/null
expect_no_receipt --verify-volume-registry-resume "$registry" "$full_receipt" 123456789 2 two
sed 's/append=published/append=resumed inode=retained absent_intent=refused alias=refused retry=verified/' \
    "$temporary/registry-seed.log" > "$registry/$registry_seed"
sed 's/publication=confirmed inode=retained/publication=confirmed stage_inode=retained/' \
    "$temporary/registry-reopen.log" > "$registry/$registry_reopen"
seal_registry
run_receipt --verify-volume-registry-resume "$registry" "$full_receipt" 123456789 2 two >/dev/null
expect_no_receipt --verify-volume-registry-capacity "$registry" "$full_receipt" 123456789 2 two
capacity_observation='PHANTOWD_RC0_DATA_VOLUME_CAPACITY admitted=1 ext4=matched https=authenticated'
awk -v report="$capacity_observation" '/^PHANTOWD_RC0_REGISTRY_SEED / { print report; print report } 1' \
    "$registry/$registry_seed" > "$temporary/registry-seed-capacity.log"
awk -v report="$capacity_observation" '
    /^PHANTOWD_RC0_REGISTRY_REOPEN / { sub(/admitted=1/, "admitted=2", report); print report }
    1
' "$registry/$registry_reopen" > "$temporary/registry-reopen-capacity.log"
cp "$temporary/registry-seed-capacity.log" "$registry/$registry_seed"
cp "$temporary/registry-reopen-capacity.log" "$registry/$registry_reopen"
seal_registry
run_receipt --verify-volume-registry-capacity "$registry" "$full_receipt" 123456789 2 two > "$temporary/receipt"
grep -Fx 'Verified RC0 volume-registry-capacity evidence for run 123456789 attempt 2 lane two' "$temporary/receipt" >/dev/null
for edit in 's/admitted=2/admitted=1/' 's/ext4=matched/ext4=unchecked/' \
    's/https=authenticated/https=unavailable/' '/^PHANTOWD_RC0_DATA_VOLUME_CAPACITY /p'
do
    sed "$edit" "$temporary/registry-reopen-capacity.log" > "$registry/$registry_reopen"
    seal_registry
    expect_no_receipt --verify-volume-registry-capacity "$registry" "$full_receipt" 123456789 2 two
done
awk '/^PHANTOWD_RC0_DATA_VOLUME_CAPACITY / && !skipped++ { next } 1' \
    "$temporary/registry-seed-capacity.log" > "$registry/$registry_seed"
cp "$temporary/registry-reopen-capacity.log" "$registry/$registry_reopen"
seal_registry
expect_no_receipt --verify-volume-registry-capacity "$registry" "$full_receipt" 123456789 2 two
cp "$temporary/registry-seed-capacity.log" "$registry/$registry_seed"
awk '
    /^PHANTOWD_RC0_DATA_VOLUME_CAPACITY / { report=$0; next }
    { print }
    /^PHANTOWD_RC0_REGISTRY_REOPEN / { print report }
' "$temporary/registry-reopen-capacity.log" > "$registry/$registry_reopen"
seal_registry
expect_no_receipt --verify-volume-registry-capacity "$registry" "$full_receipt" 123456789 2 two
cp "$temporary/registry-reopen.log" "$registry/$registry_reopen"
seal_registry
expect_no_receipt --verify-volume-registry-resume "$registry" "$full_receipt" 123456789 2 two

state_recovery="$temporary/state-recovery"
mkdir "$state_recovery"
cp "$trial/source.txt" "$trial/SHA256SUMS" "$state_recovery/"
media_log=rc0-management.state-media.log
ipv4_log=rc0-management.network-boot-review.log
chap_log=rc0-management.chap-rotation-review.log
state_boot_log state-media "EXT4-fs (sdb): re-mounted $registry_uuid ro." \
    "EXT4-fs (sdb): re-mounted $registry_uuid r/w." \
    'PHANTOWD_RC0_STATE_MEDIA_ALLOCATIONS inodes=exhausted blocks=available read_only=observed writes=refused restored=available https=authenticated policy=unchanged' \
    > "$temporary/state-media.log"
state_checker="$script_dir/qemu-rc0-check-state-recovery.sh"
if sh "$state_checker" --require-full-media-save state-media "$temporary/state-media.log"; then
    echo 'strict state-media review accepted a report without the full media save record' >&2
    exit 1
fi
state_boot_log state-media "EXT4-fs (sdb): re-mounted $registry_uuid ro." \
    "EXT4-fs (sdb): re-mounted $registry_uuid r/w." \
    'PHANTOWD_RC0_NAS_FULL_MEDIA save=refused reason=enospc console=review pending=retained policy=original tls=original https=restored' \
    'PHANTOWD_RC0_STATE_MEDIA_ALLOCATIONS inodes=exhausted blocks=available read_only=observed writes=refused restored=available https=authenticated policy=unchanged' \
    > "$temporary/state-full-media.log"
sh "$state_checker" --require-full-media-save state-media "$temporary/state-full-media.log" >/dev/null
if sh "$state_checker" --require-repeated-full-media-save state-media "$temporary/state-full-media.log"; then
    echo 'strict state-media review accepted only one full media save' >&2
    exit 1
fi
repeated='PHANTOWD_RC0_NAS_REPEATED_FULL_MEDIA saves=2 enospc=verified originals=retained policy=original tls=original https=restored'
awk -v report="$repeated" '1; /^PHANTOWD_RC0_NAS_FULL_MEDIA / { print report }' \
    "$temporary/state-full-media.log" > "$temporary/state-repeated-full-media.log"
sh "$state_checker" --require-repeated-full-media-save state-media "$temporary/state-repeated-full-media.log" >/dev/null
awk -v report="$repeated" '/^PHANTOWD_RC0_NAS_FULL_MEDIA / { print report } 1' \
    "$temporary/state-full-media.log" > "$temporary/state-out-of-order-media.log"
if sh "$state_checker" --require-repeated-full-media-save state-media "$temporary/state-out-of-order-media.log"; then
    echo 'strict state-media review accepted the repeated save record out of order' >&2
    exit 1
fi
cp "$temporary/state-media.log" "$state_recovery/$media_log"
state_boot_log network-boot-review \
    'PHANTOWD_RC0_NETWORK_BOOT_REVIEW https=authenticated policy=preserved status=review-required start=refused confirm=refused stage=retained' \
    > "$state_recovery/$ipv4_log"
state_boot_log chap-rotation-review \
    'PHANTOWD_RC0_CHAP_ROTATION_REVIEW missing=observed initial=observed before_rename=refused after_rename=observed stage=retained inode=retained resumed=verified live=refused https=authenticated' \
    > "$temporary/state-chap.log"
cp "$temporary/state-chap.log" "$state_recovery/$chap_log"
seal_state_recovery() (
    cd "$state_recovery"
    sha256sum "$media_log" "$ipv4_log" "$chap_log" source.txt SHA256SUMS > evidence.sha256
)
seal_state_recovery
run_receipt --verify-state-recovery "$state_recovery" "$full_receipt" 123456789 2 one legacy > "$temporary/receipt"
grep -Fx 'Verified RC0 state-recovery evidence for run 123456789 attempt 2 lane one' "$temporary/receipt" >/dev/null
expect_no_receipt --verify-state-recovery "$state_recovery" "$full_receipt" 123456789 2 two legacy
sed 's/resumed=verified/resumed=skipped/' "$temporary/state-chap.log" > "$state_recovery/$chap_log"
expect_no_receipt --verify-state-recovery "$state_recovery" "$full_receipt" 123456789 2 one legacy
grep -F 'state-recovery evidence checksums differ' "$temporary/receipt-error" >/dev/null
for edit in 's/resumed=verified/resumed=skipped/' 's/readonly/readwrite/' \
    '/^EXT4-fs (sdb): unmounting/d' '/^PHANTOWD_RC0_STATE_UNMOUNTED /p' \
    '/^EXT4-fs (sdb): unmounting/s/11111111/22222222/'
do
    sed "$edit" "$temporary/state-chap.log" > "$state_recovery/$chap_log"
    seal_state_recovery
    expect_no_receipt --verify-state-recovery "$state_recovery" "$full_receipt" 123456789 2 one legacy
    grep -F 'state-recovery evidence lacks an ordered result and shutdown' "$temporary/receipt-error" >/dev/null
done
awk '/^EXT4-fs \(sdb\): unmounting/ { kernel = $0; next }
    /^PHANTOWD_RC0_STATE_UNMOUNTED / { print; print kernel; next }
    1' "$temporary/state-chap.log" > "$state_recovery/$chap_log"
seal_state_recovery
run_receipt --verify-state-recovery "$state_recovery" "$full_receipt" 123456789 2 one legacy >/dev/null
sed '/^EXT4-fs (sdb): re-mounted .* ro\./d' "$temporary/state-media.log" > "$state_recovery/$media_log"
seal_state_recovery
expect_no_receipt --verify-state-recovery "$state_recovery" "$full_receipt" 123456789 2 one legacy
grep -F 'state-recovery evidence lacks an ordered result and shutdown' "$temporary/receipt-error" >/dev/null

# Exercise the exact historical inventories and the current combined record.
network_publication_log=rc0-management.network-publication-recovery.log
boot_publication_log=rc0-management.boot-publication-recovery.log
admin_recovery_log=rc0-management.admin-console-recovery.log
admin_reopen_log=rc0-management.admin-console-reopen.log
maintenance_log=rc0-management.maintenance-stop.log
cp "$temporary/state-media.log" "$state_recovery/$media_log"
cp "$temporary/state-chap.log" "$state_recovery/$chap_log"
state_boot_log network-publication-recovery \
    'PHANTOWD_RC0_NETWORK_PUBLICATION_RECOVERY review=observed proof=independent boot_grant=refused stage=retained intent=confirmed current=unchanged prior_address=selected candidate=absent https=authenticated' \
    > "$state_recovery/$network_publication_log"
state_boot_log boot-publication-recovery \
    'PHANTOWD_RC0_BOOT_PUBLICATION_RECOVERY empty=refused ordinary=refused proof=independent unknown=retained partial=retained missing=restored clone=original https=authenticated withdrawal=verified' \
    > "$state_recovery/$boot_publication_log"
state_boot_log admin-console-recovery \
    'PHANTOWD_RC0_ADMIN_CONSOLE_RECOVERY console=masked granted=refused stale=refused pending=retained unknown=retained worker=refused identity=retained reused=refused old=refused old_session=refused new=authenticated revision=2 tls=retained policy=retained' \
    > "$state_recovery/$admin_recovery_log"
state_boot_log admin-console-reopen \
    'PHANTOWD_RC0_ADMIN_CONSOLE_REOPEN boot=distinct revision=2 new=authenticated old=refused tls=retained policy=retained' \
    > "$state_recovery/$admin_reopen_log"
state_boot_log maintenance-stop \
    'PHANTOWD_RC0_MAINTENANCE_STOP nfs_unconfirmed=refused grant=retained https=authenticated drained=verified withdrawn=verified retry=verified stale_restart=withheld' \
    > "$state_recovery/$maintenance_log"

seal_recovery_layout() (
    cd "$state_recovery"
    sha256sum "$@" source.txt SHA256SUMS > evidence.sha256
)
seal_recovery_layout "$media_log" "$ipv4_log" "$chap_log" "$boot_publication_log"
run_receipt --verify-state-recovery "$state_recovery" "$full_receipt" 123456789 2 one boot-publication >/dev/null
set -- "$media_log" "$ipv4_log" "$network_publication_log" "$chap_log" "$boot_publication_log"
seal_recovery_layout "$@"
run_receipt --verify-state-recovery "$state_recovery" "$full_receipt" 123456789 2 one network-publication >/dev/null
set -- "$@" "$admin_recovery_log" "$admin_reopen_log"
seal_recovery_layout "$@"
run_receipt --verify-state-recovery "$state_recovery" "$full_receipt" 123456789 2 one admin-console >/dev/null
expect_no_receipt --verify-state-recovery "$state_recovery" "$full_receipt" 123456789 2 one
grep -F 'state-recovery evidence checksums differ' "$temporary/receipt-error" >/dev/null
set -- "$@" "$maintenance_log"
seal_recovery_layout "$@"
run_receipt --verify-state-recovery "$state_recovery" "$full_receipt" 123456789 2 one > "$temporary/receipt"
grep -Fx 'Verified RC0 state-recovery evidence for run 123456789 attempt 2 lane one' "$temporary/receipt" >/dev/null
expect_no_receipt --verify-state-recovery "$state_recovery" "$full_receipt" 123456789 2 one unexpected-layout
grep -F 'Unknown state recovery evidence layout' "$temporary/receipt-error" >/dev/null

cp "$state_recovery/$admin_reopen_log" "$temporary/state-admin-reopen.log"
sed "s/$registry_uuid/22222222-3333-4444-5555-666666666666/g" "$temporary/state-admin-reopen.log" > "$state_recovery/$admin_reopen_log"
seal_recovery_layout "$@"
expect_no_receipt --verify-state-recovery "$state_recovery" "$full_receipt" 123456789 2 one complete
grep -F 'state-recovery evidence lacks both administrator recovery boots on the same state disk' "$temporary/receipt-error" >/dev/null
cp "$temporary/state-admin-reopen.log" "$state_recovery/$admin_reopen_log"
seal_recovery_layout "$@"
mv "$state_recovery/$network_publication_log" "$temporary/network-publication-recovery.log"
expect_no_receipt --verify-state-recovery "$state_recovery" "$full_receipt" 123456789 2 one complete
grep -F 'state-recovery evidence requires a regular rc0-management.network-publication-recovery.log' "$temporary/receipt-error" >/dev/null
cp "$temporary/network-publication-recovery.log" "$state_recovery/$network_publication_log"
read_only_log=rc0-management.state-media-read-only.log
expect_no_receipt --verify-state-recovery "$state_recovery" "$full_receipt" 123456789 2 one read-only-save
grep -F "state-recovery evidence requires a regular $read_only_log" "$temporary/receipt-error" >/dev/null
state_boot_log state-media-read-only "EXT4-fs (sdb): re-mounted $registry_uuid ro." \
    "EXT4-fs (sdb): re-mounted $registry_uuid r/w." \
    'PHANTOWD_RC0_NAS_READ_ONLY_SAVE save=refused reason=read_only https=authenticated policy=original stage=absent explicit_retry=verified revision=2' \
    > "$temporary/state-read-only.log"
cp "$temporary/state-read-only.log" "$state_recovery/$read_only_log"
# The archive inserts read-only immediately after state-media.
shift
set -- "$media_log" "$read_only_log" "$@"
seal_recovery_layout "$@"
expect_no_receipt --verify-state-recovery "$state_recovery" "$full_receipt" 123456789 2 one read-only-save
grep -F "state-recovery evidence lacks an ordered result and shutdown in $media_log" "$temporary/receipt-error" >/dev/null
cp "$temporary/state-repeated-full-media.log" "$state_recovery/$media_log"
seal_recovery_layout "$@"
run_receipt --verify-state-recovery "$state_recovery" "$full_receipt" 123456789 2 one read-only-save >/dev/null
sed 's/explicit_retry=verified/explicit_retry=skipped/' "$temporary/state-read-only.log" > "$state_recovery/$read_only_log"
seal_recovery_layout "$@"
expect_no_receipt --verify-state-recovery "$state_recovery" "$full_receipt" 123456789 2 one read-only-save
grep -F "state-recovery evidence lacks an ordered result and shutdown in $read_only_log" "$temporary/receipt-error" >/dev/null

cp "$temporary/state-read-only.log" "$state_recovery/$read_only_log"
seal_recovery_layout "$@"
run_receipt --verify-state-recovery "$state_recovery" "$full_receipt" 123456789 2 one read-only-save >/dev/null
expect_no_receipt --verify-state-recovery "$state_recovery" "$full_receipt" 123456789 2 one file-services-read-only-save
grep -F "state-recovery evidence lacks an ordered result and shutdown in $read_only_log" "$temporary/receipt-error" >/dev/null
file_services_read_only='PHANTOWD_RC0_FILE_SERVICES_READ_ONLY_SAVE save=refused reason=read_only https=authenticated policy=original'
awk -v report="$file_services_read_only" '/^PHANTOWD_RC0_NAS_READ_ONLY_SAVE / { print report } 1' \
    "$temporary/state-read-only.log" > "$temporary/state-read-only-file-services.log"
cp "$temporary/state-read-only-file-services.log" "$state_recovery/$read_only_log"
seal_recovery_layout "$@"
run_receipt --verify-state-recovery "$state_recovery" "$full_receipt" 123456789 2 one file-services-read-only-save >/dev/null
awk -v report="$file_services_read_only" '1; /^PHANTOWD_RC0_NAS_READ_ONLY_SAVE / { print report }' \
    "$temporary/state-read-only.log" > "$state_recovery/$read_only_log"
seal_recovery_layout "$@"
expect_no_receipt --verify-state-recovery "$state_recovery" "$full_receipt" 123456789 2 one file-services-read-only-save
grep -F "state-recovery evidence lacks an ordered result and shutdown in $read_only_log" "$temporary/receipt-error" >/dev/null

cp "$temporary/state-read-only-file-services.log" "$state_recovery/$read_only_log"
seal_recovery_layout "$@"
expect_no_receipt --verify-state-recovery "$state_recovery" "$full_receipt" 123456789 2 one file-services-staged-chap
grep -F "state-recovery evidence lacks an ordered result and shutdown in $chap_log" "$temporary/receipt-error" >/dev/null
staged_chap='PHANTOWD_RC0_CHAP_STAGE_PUBLICATION exact=verified mismatch=refused same_object=refused staged_inode=retained retry=verified confirmation=separate'
cp "$state_recovery/$chap_log" "$temporary/legacy-chap.log"
awk -v report="$staged_chap" '1; /^PHANTOWD_RC0_CHAP_ROTATION_REVIEW / { print report }' \
    "$temporary/legacy-chap.log" > "$state_recovery/$chap_log"
seal_recovery_layout "$@"
run_receipt --verify-state-recovery "$state_recovery" "$full_receipt" 123456789 2 one file-services-staged-chap >/dev/null
awk -v report="$staged_chap" '/^PHANTOWD_RC0_CHAP_ROTATION_REVIEW / { print report } 1' \
    "$temporary/legacy-chap.log" > "$state_recovery/$chap_log"
seal_recovery_layout "$@"
expect_no_receipt --verify-state-recovery "$state_recovery" "$full_receipt" 123456789 2 one file-services-staged-chap

awk -v report="$staged_chap" '1; /^PHANTOWD_RC0_CHAP_ROTATION_REVIEW / { print report }' \
    "$temporary/legacy-chap.log" > "$state_recovery/$chap_log"
seal_recovery_layout "$@"
run_receipt --verify-state-recovery "$state_recovery" "$full_receipt" 123456789 2 one file-services-staged-chap >/dev/null
expect_no_receipt --verify-state-recovery "$state_recovery" "$full_receipt" 123456789 2 one stopped-network-review
grep -F "state-recovery evidence lacks an ordered result and shutdown in $ipv4_log" "$temporary/receipt-error" >/dev/null
awk '/^PHANTOWD_RC0_NETWORK_BOOT_REVIEW / {
        print "PHANTOWD_RC0_INIT_STATUS state=review-required"
        print "PHANTOWD_RC0_INIT_REVIEW_REASON reason=network-trial-state-unconfirmed"
        print "PHANTOWD_RC0_INIT_STATUS state=stopped"
        print "PHANTOWD_RC0_INIT_STATUS state=review-required"
        print "PHANTOWD_RC0_INIT_REVIEW_REASON reason=network-trial-publication-unconfirmed"
        print "PHANTOWD_RC0_INIT_STATUS state=review-required"
        print "PHANTOWD_RC0_INIT_REVIEW_REASON reason=network-trial-publication-unconfirmed"
        print "PHANTOWD_RC0_STOPPED_NETWORK_REVIEW missing=review empty=stopped intent=review stage=review evidence=retained"
    }
    1' "$state_recovery/$ipv4_log" > "$temporary/state-stopped-network.log"
cp "$temporary/state-stopped-network.log" "$state_recovery/$ipv4_log"
seal_recovery_layout "$@"
run_receipt --verify-state-recovery "$state_recovery" "$full_receipt" 123456789 2 one stopped-network-review >/dev/null
for edit in '/^PHANTOWD_RC0_STOPPED_NETWORK_REVIEW /d' \
    '/^PHANTOWD_RC0_INIT_REVIEW_REASON reason=network-trial-state-unconfirmed/d' \
    's/state=stopped/state=ready/' '/^PHANTOWD_RC0_INIT_STATUS state=stopped/p' \
    's/evidence=retained/evidence=changed/'
do
    sed "$edit" "$temporary/state-stopped-network.log" > "$state_recovery/$ipv4_log"
    seal_recovery_layout "$@"
    expect_no_receipt --verify-state-recovery "$state_recovery" "$full_receipt" 123456789 2 one stopped-network-review
    grep -F "state-recovery evidence lacks an ordered result and shutdown in $ipv4_log" "$temporary/receipt-error" >/dev/null
done
awk '/^PHANTOWD_RC0_STOPPED_NETWORK_REVIEW / { stopped = $0; next }
    1; /^PHANTOWD_RC0_NETWORK_BOOT_REVIEW / { print stopped }' \
    "$temporary/state-stopped-network.log" > "$state_recovery/$ipv4_log"
seal_recovery_layout "$@"
expect_no_receipt --verify-state-recovery "$state_recovery" "$full_receipt" 123456789 2 one stopped-network-review
grep -F "state-recovery evidence lacks an ordered result and shutdown in $ipv4_log" "$temporary/receipt-error" >/dev/null

cp "$temporary/state-stopped-network.log" "$state_recovery/$ipv4_log"
seal_recovery_layout "$@"
run_receipt --verify-state-recovery "$state_recovery" "$full_receipt" 123456789 2 one stopped-network-review >/dev/null
expect_no_receipt --verify-state-recovery "$state_recovery" "$full_receipt" 123456789 2 one state-inode-save
grep -F "state-recovery evidence lacks an ordered result and shutdown in $media_log" "$temporary/receipt-error" >/dev/null
inode_save='PHANTOWD_RC0_NAS_INODE_SAVE_REFUSAL nas=refused file_services=refused no_stage=verified policy=original explicit_retry=verified'
awk -v report="$inode_save" '/^PHANTOWD_RC0_NAS_FULL_MEDIA / { print report } 1' \
    "$temporary/state-repeated-full-media.log" > "$temporary/state-inode-save.log"
cp "$temporary/state-inode-save.log" "$state_recovery/$media_log"
seal_recovery_layout "$@"
run_receipt --verify-state-recovery "$state_recovery" "$full_receipt" 123456789 2 one state-inode-save >/dev/null
for edit in '/^PHANTOWD_RC0_NAS_INODE_SAVE_REFUSAL /p' 's/explicit_retry=verified/explicit_retry=missing/'; do
    sed "$edit" "$temporary/state-inode-save.log" > "$state_recovery/$media_log"
    seal_recovery_layout "$@"
    expect_no_receipt --verify-state-recovery "$state_recovery" "$full_receipt" 123456789 2 one state-inode-save
done
awk -v report="$inode_save" '1; /^PHANTOWD_RC0_NAS_FULL_MEDIA / { print report }' \
    "$temporary/state-repeated-full-media.log" > "$state_recovery/$media_log"
seal_recovery_layout "$@"
expect_no_receipt --verify-state-recovery "$state_recovery" "$full_receipt" 123456789 2 one state-inode-save

cp "$temporary/state-inode-save.log" "$state_recovery/$media_log"
seal_recovery_layout "$@"
run_receipt --verify-state-recovery "$state_recovery" "$full_receipt" 123456789 2 one state-inode-save >/dev/null
expect_no_receipt --verify-state-recovery "$state_recovery" "$full_receipt" 123456789 2 one stopped-nas-review
grep -F "state-recovery evidence lacks an ordered result and shutdown in $media_log" "$temporary/receipt-error" >/dev/null
awk '/^PHANTOWD_RC0_NAS_REPEATED_FULL_MEDIA / {
        print "PHANTOWD_RC0_INIT_REVIEW_REASON reason=nas-policy-publication-unconfirmed"
        print "PHANTOWD_RC0_INIT_REVIEW_REASON reason=nas-policy-publication-unconfirmed"
        print "PHANTOWD_RC0_INIT_STATUS state=stopped"
        print "PHANTOWD_RC0_INIT_REVIEW_REASON reason=nas-policy-confirmation-unavailable"
        print "PHANTOWD_RC0_INIT_STATUS state=stopped"
        print
        print "PHANTOWD_RC0_STOPPED_NAS_POLICY pending=review evidence=retained recovered=stopped stale_grant=review confirmed_grant=stopped"
        next
    }
    1' "$temporary/state-inode-save.log" > "$temporary/state-stopped-nas.log"
cp "$temporary/state-stopped-nas.log" "$state_recovery/$media_log"
seal_recovery_layout "$@"
run_receipt --verify-state-recovery "$state_recovery" "$full_receipt" 123456789 2 one stopped-nas-review >/dev/null
for edit in '/^PHANTOWD_RC0_INIT_STATUS state=stopped/d' \
    '/^PHANTOWD_RC0_INIT_REVIEW_REASON reason=nas-policy-confirmation-unavailable/p' \
    's/evidence=retained recovered=stopped/evidence=changed recovered=stopped/'
do
    sed "$edit" "$temporary/state-stopped-nas.log" > "$state_recovery/$media_log"
    seal_recovery_layout "$@"
    expect_no_receipt --verify-state-recovery "$state_recovery" "$full_receipt" 123456789 2 one stopped-nas-review
    grep -F "state-recovery evidence lacks an ordered result and shutdown in $media_log" "$temporary/receipt-error" >/dev/null
done

cp "$temporary/state-stopped-nas.log" "$state_recovery/$media_log"
seal_recovery_layout "$@"
expect_no_receipt --verify-state-recovery "$state_recovery" "$full_receipt" 123456789 2 one state-block-save
grep -F "state-recovery evidence lacks an ordered result and shutdown in $media_log" "$temporary/receipt-error" >/dev/null
block_save='PHANTOWD_RC0_NAS_BLOCK_SAVE_REFUSAL nas=refused file_services=refused no_stage=verified policy=original explicit_retry=verified'
awk -v report="$block_save" '1; /^PHANTOWD_RC0_NAS_INODE_SAVE_REFUSAL / { print report }' \
    "$temporary/state-stopped-nas.log" > "$temporary/state-block-save.log"
cp "$temporary/state-block-save.log" "$state_recovery/$media_log"
seal_recovery_layout "$@"
run_receipt --verify-state-recovery "$state_recovery" "$full_receipt" 123456789 2 one state-block-save >/dev/null
for edit in '/^PHANTOWD_RC0_NAS_BLOCK_SAVE_REFUSAL /p' \
    '/^PHANTOWD_RC0_NAS_BLOCK_SAVE_REFUSAL /s/no_stage=verified/no_stage=changed/'
do
    sed "$edit" "$temporary/state-block-save.log" > "$state_recovery/$media_log"
    seal_recovery_layout "$@"
    expect_no_receipt --verify-state-recovery "$state_recovery" "$full_receipt" 123456789 2 one state-block-save
    grep -F "state-recovery evidence lacks an ordered result and shutdown in $media_log" "$temporary/receipt-error" >/dev/null
done

initial="$temporary/initial-recovery"
mkdir "$initial"
cp "$trial/source.txt" "$trial/SHA256SUMS" "$initial/"
stage=rc0-management.initial-recovery-stage.log
resume=rc0-management.initial-recovery-resume.log
printf '%s\r\n' \
    'PHANTOWD_RC0_INITIAL_RECOVERY_STAGE roles=complete synced=true shutdown=awaited' \
    'PHANTOWD_RC0_INITIAL_RECOVERY_INTERRUPTED guest=armv5 signal=SIGKILL synced=true' > "$initial/$stage"
printf '%s\r\n' \
    '[   4.000000] EXT4-fs (sdb): recovery complete' \
    'PHANTOWD_RC0_INITIAL_RETENTION_READY original_inode=retained partial_bytes=unchanged no_replace=verified retry=verified renewed_provisioning=verified published_state=protected' \
    'PHANTOWD_RC0_INITIAL_REVIEW_READY busy=refused empty=verified incomplete=verified fifo=refused conflict=flagged unknown=flagged published=verified' \
    'PHANTOWD_RC0_INITIAL_RECOVERY_READY mismatch=refused aliases=refused unknown=retained roles=unchanged retry=verified https_admin=verified unmounted=true' \
    '[  10.000000] reboot: Restarting system' > "$temporary/initial-resume.log"
cp "$temporary/initial-resume.log" "$initial/$resume"
write_initial_checksums() (
    cd "$initial"
    sha256sum "$stage" "$resume" source.txt SHA256SUMS > evidence.sha256
)
write_initial_checksums
run_receipt --verify-initial-recovery "$initial" "$full_receipt" 123456789 2 one > "$temporary/receipt"
grep -Fx 'Verified RC0 initial-recovery evidence for run 123456789 attempt 2 lane one' "$temporary/receipt" >/dev/null
expect_no_receipt --verify-initial-recovery "$initial" "$full_receipt" 123456789 2 two
expect_no_receipt --verify-initial-recovery "$initial" "$temporary/other-run" 123456789 2 one
printf 'changed log\n' >> "$initial/$resume"
expect_no_receipt --verify-initial-recovery "$initial" "$full_receipt" 123456789 2 one
sed '1d' "$temporary/initial-resume.log" > "$initial/$resume"
write_initial_checksums
expect_no_receipt --verify-initial-recovery "$initial" "$full_receipt" 123456789 2 one
grep -F 'initial-recovery evidence lacks ordered' "$temporary/receipt-error" >/dev/null
cp "$temporary/initial-resume.log" "$initial/$resume"
sed '$d' "$initial/$stage" > "$temporary/initial-without-interruption.log"
mv "$temporary/initial-without-interruption.log" "$initial/$stage"
write_initial_checksums
expect_no_receipt --verify-initial-recovery "$initial" "$full_receipt" 123456789 2 one
grep -F 'initial-recovery evidence lacks ordered' "$temporary/receipt-error" >/dev/null
tls="$temporary/tls-persistence"
mkdir "$tls"
cp "$trial/source.txt" "$trial/SHA256SUMS" "$tls/"
original_certificate=$(printf '%064d' 1)
replacement_certificate=$(printf '%064d' 2)
for phase in seed verify rotated; do
    case "$phase" in
        rotated) certificate=$replacement_certificate ;;
        *) certificate=$original_certificate ;;
    esac
    {
        printf 'PHANTOWD_RC0_TLS_CERTIFICATE phase=%s sha256=%s\r\n' "$phase" "$certificate"
        if [ "$phase" = verify ]; then
            printf '%s\r\n' 'PHANTOWD_RC0_TLS_ROTATION live=refused wrong_fingerprint=refused stale=refused replacement=published'
            printf 'PHANTOWD_RC0_TLS_CERTIFICATE phase=replacement sha256=%s\r\n' "$replacement_certificate"
        fi
        printf 'PHANTOWD_RC0_SUPERVISOR_READY phase=%s https_login=true tls=local_provisioned policy=confirmed same_file=refused wrong_bytes=refused synthetic_state=true clean_stop=true\r\n' "$phase"
        printf 'PHANTOWD_RC0_STATE_UNMOUNTED phase=%s\r\n' "$phase"
        printf '%s\r\n' '[   12.000000] reboot: Restarting system'
    } > "$temporary/rc0-management.$phase.log"
    cp "$temporary/rc0-management.$phase.log" "$tls/"
done
write_tls_checksums() (
    cd "$tls"
    sha256sum rc0-management.seed.log rc0-management.verify.log rc0-management.rotated.log source.txt SHA256SUMS > evidence.sha256
)
write_tls_checksums
run_receipt --verify-tls-persistence "$tls" "$full_receipt" 123456789 2 one > "$temporary/receipt"
grep -Fx 'Verified RC0 tls-persistence evidence for run 123456789 attempt 2 lane one' "$temporary/receipt" >/dev/null
expect_no_receipt --verify-tls-persistence "$tls" "$full_receipt" 123456789 2 two
expect_no_receipt --verify-tls-persistence "$tls" "$temporary/other-run" 123456789 2 one
sed "1s/$replacement_certificate/$original_certificate/" "$temporary/rc0-management.rotated.log" > "$tls/rc0-management.rotated.log"
expect_no_receipt --verify-tls-persistence "$tls" "$full_receipt" 123456789 2 one
write_tls_checksums
expect_no_receipt --verify-tls-persistence "$tls" "$full_receipt" 123456789 2 one
grep -F 'TLS persistence evidence lacks ordered' "$temporary/receipt-error" >/dev/null
cp "$temporary/rc0-management.rotated.log" "$tls/"
sed '/^PHANTOWD_RC0_SUPERVISOR_READY /d' "$temporary/rc0-management.seed.log" > "$tls/rc0-management.seed.log"
write_tls_checksums
expect_no_receipt --verify-tls-persistence "$tls" "$full_receipt" 123456789 2 one
grep -F 'TLS persistence evidence lacks ordered' "$temporary/receipt-error" >/dev/null
cp "$temporary/rc0-management.seed.log" "$tls/"
awk 'NR == 2 { rotation = $0; next } { print } NR == 3 { print rotation }' \
    "$temporary/rc0-management.verify.log" > "$tls/rc0-management.verify.log"
write_tls_checksums
expect_no_receipt --verify-tls-persistence "$tls" "$full_receipt" 123456789 2 one
grep -F 'TLS persistence evidence lacks ordered' "$temporary/receipt-error" >/dev/null
awk -v original="$original_certificate" '
    { print }
    NR == 1 {
        printf "PHANTOWD_RC0_TLS_CERTIFICATE phase=full-media-recovery sha256=%s\r\n", original
        print "PHANTOWD_RC0_TLS_FULL_MEDIA replace=refused reason=enospc original=unchanged stage=retained https=restored\r"
    }
' "$temporary/rc0-management.verify.log" > "$temporary/tls-full-media.log"
cp "$temporary/tls-full-media.log" "$tls/rc0-management.verify.log"
write_tls_checksums
run_receipt --verify-tls-persistence "$tls" "$full_receipt" 123456789 2 one > "$temporary/receipt"
grep -Fx 'Verified RC0 tls-persistence evidence for run 123456789 attempt 2 lane one' "$temporary/receipt" >/dev/null
sed '/^PHANTOWD_RC0_TLS_FULL_MEDIA /d' "$temporary/tls-full-media.log" > "$tls/rc0-management.verify.log"
write_tls_checksums
expect_no_receipt --verify-tls-persistence "$tls" "$full_receipt" 123456789 2 one
sed "/phase=full-media-recovery /s/$original_certificate/$replacement_certificate/" \
    "$temporary/tls-full-media.log" > "$tls/rc0-management.verify.log"
write_tls_checksums
expect_no_receipt --verify-tls-persistence "$tls" "$full_receipt" 123456789 2 one
cp "$temporary/tls-full-media.log" "$tls/rc0-management.verify.log"
rotated="$tls/rc0-management.rotated.log"
publication='PHANTOWD_RC0_PUBLICATION_RESUME incomplete=refused changed=retained complete=resumed clone=original startup=held withdrawal=verified'
withdrawal='PHANTOWD_RC0_WITHDRAWAL_RESUME busy=reviewed attached=resumed detached=resumed partial_cleanup=resumed unknown=preserved original_state=unchanged'
expect_no_boot_resumption() {
    write_tls_checksums
    expect_no_receipt --verify-tls-and-boot-resumption "$tls" "$full_receipt" 123456789 2 one
    grep -F 'TLS and boot resumption evidence lacks ordered completion markers' "$temporary/receipt-error" >/dev/null
}
expect_no_boot_resumption
for fault in missing reordered duplicate changed; do
    {
        case "$fault" in
            missing) printf '%s\r\n' "$withdrawal" ;;
            reordered) printf '%s\r\n' "$withdrawal" "$publication" ;;
            duplicate) printf '%s\r\n' "$publication" "$publication" "$withdrawal" ;;
            changed) printf '%s\r\n' "${publication%withdrawal=verified}withdrawal=unknown" "$withdrawal" ;;
        esac
        cat "$temporary/rc0-management.rotated.log"
    } > "$rotated"
    expect_no_boot_resumption
done
{
    printf '%s\r\n' "$publication" "$withdrawal"
    cat "$temporary/rc0-management.rotated.log"
} > "$rotated"
{
    printf '%s\r\n' "$publication"
    cat "$temporary/tls-full-media.log"
} > "$tls/rc0-management.verify.log"
expect_no_boot_resumption
cp "$temporary/rc0-management.verify.log" "$tls/rc0-management.verify.log"
expect_no_boot_resumption
cp "$temporary/tls-full-media.log" "$tls/rc0-management.verify.log"
write_tls_checksums
run_receipt --verify-tls-and-boot-resumption "$tls" "$full_receipt" 123456789 2 one > "$temporary/receipt"
grep -Fx 'Verified RC0 tls-and-boot-resumption evidence for run 123456789 attempt 2 lane one' "$temporary/receipt" >/dev/null
expect_no_receipt --verify-tls-repeated-media "$tls" "$full_receipt" 123456789 2 one
tls_repeated='PHANTOWD_RC0_TLS_FULL_MEDIA_REPEATED failures=2 original_inodes=retained retention_retry=verified https=restored'
awk -v marker="$tls_repeated" '{ print } /^PHANTOWD_RC0_TLS_FULL_MEDIA / { print marker "\r" }' \
    "$temporary/tls-full-media.log" > "$temporary/tls-repeated-media.log"
cp "$temporary/tls-repeated-media.log" "$tls/rc0-management.verify.log"
write_tls_checksums
run_receipt --verify-tls-repeated-media "$tls" "$full_receipt" 123456789 2 one > "$temporary/receipt"
grep -Fx 'Verified RC0 tls-repeated-media evidence for run 123456789 attempt 2 lane one' "$temporary/receipt" >/dev/null
for edit in '4p' '4{h;d;};5G' '4s/failures=2/failures=1/'; do
    sed "$edit" "$temporary/tls-repeated-media.log" > "$tls/rc0-management.verify.log"
    write_tls_checksums
    expect_no_receipt --verify-tls-repeated-media "$tls" "$full_receipt" 123456789 2 one
done
restore="$temporary/nas-restore"
mkdir "$restore"
cp "$trial/source.txt" "$trial/SHA256SUMS" "$restore/"
for phase in restore-seed restore-reopen; do
    case "$phase" in
        restore-seed) marker='PHANTOWD_RC0_NAS_RESTORE_SAVED https=verified preview=unchanged explicit_put=verified stale=refused revision=2' ;;
        restore-reopen) marker='PHANTOWD_RC0_NAS_RESTORE_REOPENED https=verified stale_confirmation=refused exact_bytes=verified revision=2' ;;
    esac
    printf '%s\r\n' "$marker" "PHANTOWD_RC0_STATE_UNMOUNTED phase=$phase" \
        '[   12.000000] reboot: Restarting system' > "$temporary/rc0-management.$phase.log"
    cp "$temporary/rc0-management.$phase.log" "$restore/"
done
write_restore_checksums() (
    cd "$restore"
    sha256sum rc0-management.restore-seed.log rc0-management.restore-reopen.log source.txt SHA256SUMS > evidence.sha256
)
write_restore_checksums
run_receipt --verify-nas-restore "$restore" "$full_receipt" 123456789 2 one > "$temporary/receipt"
grep -Fx 'Verified RC0 nas-restore evidence for run 123456789 attempt 2 lane one' "$temporary/receipt" >/dev/null
expect_no_receipt --verify-nas-restore "$restore" "$full_receipt" 123456789 2 two
expect_no_receipt --verify-nas-restore "$restore" "$temporary/other-run" 123456789 2 one
sed 's/exact_bytes=verified/exact_bytes=changed/' \
    "$temporary/rc0-management.restore-reopen.log" > "$restore/rc0-management.restore-reopen.log"
expect_no_receipt --verify-nas-restore "$restore" "$full_receipt" 123456789 2 one
write_restore_checksums
expect_no_receipt --verify-nas-restore "$restore" "$full_receipt" 123456789 2 one
grep -F 'NAS restore evidence lacks ordered' "$temporary/receipt-error" >/dev/null
cp "$temporary/rc0-management.restore-reopen.log" "$restore/"
awk 'NR == 1 { saved = $0; next } { print } NR == 2 { print saved }' \
    "$temporary/rc0-management.restore-seed.log" > "$restore/rc0-management.restore-seed.log"
write_restore_checksums
expect_no_receipt --verify-nas-restore "$restore" "$full_receipt" 123456789 2 one
grep -F 'NAS restore evidence lacks ordered' "$temporary/receipt-error" >/dev/null
cp "$temporary/rc0-management.restore-seed.log" "$restore/"
expect_no_receipt --verify-nas-restore-recovery "$restore" "$full_receipt" 123456789 2 one
recovery_log="$restore/rc0-management.restore-recovery.log"
recovery_marker='PHANTOWD_RC0_NAS_RESTORE_RECOVERED stale=refused pending=retained same_file=refused incomplete_boot=refused live_recovery=refused receipt=verified inode=retained https=verified revision=2'
write_restore_recovery_checksums() (
    cd "$restore"
    sha256sum rc0-management.restore-seed.log rc0-management.restore-reopen.log rc0-management.restore-recovery.log source.txt SHA256SUMS > evidence.sha256
)
printf '%s\r\n' "$recovery_marker" 'PHANTOWD_RC0_STATE_UNMOUNTED phase=restore-recovery' \
    '[   12.000000] reboot: Restarting system' > "$recovery_log"
write_restore_recovery_checksums
run_receipt --verify-nas-restore-recovery "$restore" "$full_receipt" 123456789 2 one > "$temporary/receipt"
grep -Fx 'Verified RC0 nas-restore-recovery evidence for run 123456789 attempt 2 lane one' "$temporary/receipt" >/dev/null
sed 's/receipt=verified/receipt=missing/' "$recovery_log" > "$temporary/recovery-wrong"
mv "$temporary/recovery-wrong" "$recovery_log"
write_restore_recovery_checksums
expect_no_receipt --verify-nas-restore-recovery "$restore" "$full_receipt" 123456789 2 one
grep -F 'NAS restore evidence lacks ordered' "$temporary/receipt-error" >/dev/null
intent_gap_prefix='PHANTOWD_RC0_NAS_INTENT_GAP_RETAINED'
intent_gap_result='boot_before_recovery=refused original=retained retry=verified'
old_receipt_marker='PHANTOWD_RC0_NAS_OLD_RECEIPT_RETAINED review=observed boot_before_recovery=refused original=retained retry=verified https=verified revision=4'
{
    printf '%s\r\n' "$intent_gap_prefix prior_receipt=false $intent_gap_result revision=1"
    cat "$temporary/rc0-management.restore-seed.log"
} > "$restore/rc0-management.restore-seed.log"
{
    printf '%s\r\n' "$intent_gap_prefix prior_receipt=true $intent_gap_result revision=3" \
        'PHANTOWD_RC0_NAS_PUBLICATION_REVIEW missing_receipt=observed pending=observed confirmed=observed live=refused original=retained revision=2'
    printf '%s\r\n' "$recovery_marker" 'PHANTOWD_RC0_STATE_UNMOUNTED phase=restore-recovery' \
        '[   12.000000] reboot: Restarting system'
} > "$temporary/recovery-without-old-receipt"
cp "$temporary/recovery-without-old-receipt" "$recovery_log"
write_restore_recovery_checksums
expect_no_receipt --verify-nas-restore-old-receipt "$restore" "$full_receipt" 123456789 2 one
{
    sed -n '1p' "$temporary/recovery-without-old-receipt"
    printf '%s\r\n' "$old_receipt_marker"
    sed '1d' "$temporary/recovery-without-old-receipt"
} > "$recovery_log"
write_restore_recovery_checksums
run_receipt --verify-nas-restore-old-receipt "$restore" "$full_receipt" 123456789 2 one > "$temporary/receipt"
grep -Fx 'Verified RC0 nas-restore-old-receipt evidence for run 123456789 attempt 2 lane one' "$temporary/receipt" >/dev/null
expect_no_receipt --verify-nas-restore-repeated-receipt "$restore" "$full_receipt" 123456789 2 one
repeated_receipt='PHANTOWD_RC0_NAS_RECEIPT_CONFIRM_RETRIED full_media=verified stages=2 original_inodes=retained boot_before_confirmation=refused receipt=verified revision=2'
cp "$recovery_log" "$temporary/recovery-without-repeated-receipt"
{
    printf '%s\r\n' "$repeated_receipt"
    cat "$temporary/recovery-without-repeated-receipt"
} > "$recovery_log"
write_restore_recovery_checksums
run_receipt --verify-nas-restore-repeated-receipt "$restore" "$full_receipt" 123456789 2 one > "$temporary/receipt"
grep -Fx 'Verified RC0 nas-restore-repeated-receipt evidence for run 123456789 attempt 2 lane one' "$temporary/receipt" >/dev/null
expect_no_receipt --verify-nas-restore-repeated-unpublished "$restore" "$full_receipt" 123456789 2 one
grep -F 'NAS restore evidence lacks ordered' "$temporary/receipt-error" >/dev/null
repeated_unpublished='PHANTOWD_RC0_NAS_UNPUBLISHED_REPEATED attempts=2 originals=retained interrupted_move=resumed default_collision=refused revision=2'
awk -v report="$repeated_unpublished" '1; NR == 1 { print report }' "$recovery_log" > "$temporary/recovery-with-unpublished"
cp "$temporary/recovery-with-unpublished" "$recovery_log"
write_restore_recovery_checksums
run_receipt --verify-nas-restore-repeated-unpublished "$restore" "$full_receipt" 123456789 2 one > "$temporary/receipt"
grep -Fx 'Verified RC0 nas-restore-repeated-unpublished evidence for run 123456789 attempt 2 lane one' "$temporary/receipt" >/dev/null
printf '%s\r\n' "$repeated_unpublished" >> "$recovery_log"
write_restore_recovery_checksums
expect_no_receipt --verify-nas-restore-repeated-unpublished "$restore" "$full_receipt" 123456789 2 one
grep -F 'NAS restore evidence lacks ordered' "$temporary/receipt-error" >/dev/null
awk -v report="$repeated_receipt" '1; /^PHANTOWD_RC0_NAS_OLD_RECEIPT_RETAINED / { print report }' \
    "$temporary/recovery-without-repeated-receipt" > "$recovery_log"
write_restore_recovery_checksums
expect_no_receipt --verify-nas-restore-repeated-receipt "$restore" "$full_receipt" 123456789 2 one
aliased_build="$temporary/aliased-build"
cp -a "$rc0_b" "$aliased_build"
unlink "$aliased_build/rc0-armv5/zImage"
ln "$rc0_a/rc0-armv5/zImage" "$aliased_build/rc0-armv5/zImage"
expect_rejection "a shared file inode in separate RC0 directories" --rc0-with-lane-evidence "$rc0_a" "$aliased_build"
grep -F 'build-artifact sets share file objects' "$temporary/rejection.log" >/dev/null
expect_no_receipt "$rc0_a" "$aliased_build" 123456789 2
mv "$rc0_b" "$temporary/unavailable-peer"
run_receipt --verify-candidate "$rc0_a" "$full_receipt" 123456789 2 one > "$temporary/receipt"
printf '%s\n' format=phantowd-rc0-candidate-check-v1 "commit=$commit" "tree=$tree" \
    run_id=123456789 run_attempt=2 lane=one flashable=no installable=no \
    matches_comparison_receipt=yes > "$temporary/expected-candidate-check"
cmp "$temporary/expected-candidate-check" "$temporary/receipt"
mv "$temporary/unavailable-peer" "$rc0_b"
run_receipt --verify-candidate "$rc0_b" "$full_receipt" 123456789 2 two > "$temporary/receipt"
grep -Fx 'lane=two' "$temporary/receipt" >/dev/null
expect_no_receipt --verify-candidate "$rc0_a" "$full_receipt" 123456789 2 two
expect_no_receipt --verify-candidate "$rc0_a" "$full_receipt" 123456789 3 one
expect_no_receipt --verify-candidate "$rc0_a" "$full_receipt" 123456790 2 one
expect_no_receipt --verify-candidate "$rc0_a" "$full_receipt" 123456789 2 three
ln -s "$full_receipt" "$temporary/receipt-alias"
expect_no_receipt --verify-candidate "$rc0_a" "$temporary/receipt-alias" 123456789 2 one
mkfifo "$temporary/receipt-fifo"
expect_no_receipt --verify-candidate "$rc0_a" "$temporary/receipt-fifo" 123456789 2 one
cp "$full_receipt" "$temporary/candidate-drift"
printf '\n' >> "$temporary/candidate-drift"
expect_no_receipt --verify-candidate "$rc0_a" "$temporary/candidate-drift" 123456789 2 one
printf '\n' >> "$rc0_a/rc0-armv5/SHA256SUMS"
expect_no_receipt --verify-candidate "$rc0_a" "$full_receipt" 123456789 2 one
rc0_manifest "$rc0_a"
printf 'changed candidate SBOM\n' >> "$rc0_a/rc0-armv5/sbom.cdx.json"
rc0_manifest "$rc0_a"
expect_no_receipt --verify-candidate "$rc0_a" "$full_receipt" 123456789 2 one
grep -F 'candidate does not match the full comparison receipt' "$temporary/receipt-error" >/dev/null
cp "$rc0_b/rc0-armv5/sbom.cdx.json" "$rc0_b/rc0-armv5/SHA256SUMS" "$rc0_a/rc0-armv5/"
expect_no_receipt "$rc0_a" "$rc0_a/." 123456789 2
grep -F 'comparison requires two distinct build directories' "$temporary/receipt-error" >/dev/null
expect_no_receipt "$rc0_a" "$rc0_b" invalid 2
expect_no_receipt "$rc0_a" "$rc0_b" 123456789 02
grep -F 'run ID and attempt must be positive decimal integers' "$temporary/receipt-error" >/dev/null
expect_no_receipt "$rc0_a" "$rc0_b" 123456789 3
expect_no_receipt "$rc0_a" "$rc0_b" 123456790 2
expect_no_receipt "$rc0_b" "$rc0_a" 123456789 2
cp "$rc0_a/source.txt" "$rc0_b/source.txt"
expect_no_receipt "$rc0_a" "$rc0_b" 123456789 2
grep -F 'build evidence for lane two has a mismatched identity' "$temporary/receipt-error" >/dev/null
sed 's/^tree=.*/tree=wrong/' "$temporary/source-two" > "$rc0_b/source.txt"
expect_no_receipt "$rc0_a" "$rc0_b" 123456789 2
rm "$rc0_b/source.txt"
ln -s "$temporary/source-two" "$rc0_b/source.txt"
expect_no_receipt "$rc0_a" "$rc0_b" 123456789 2
rm "$rc0_b/source.txt"
mkfifo "$rc0_b/source.txt"
expect_no_receipt "$rc0_a" "$rc0_b" 123456789 2
rm "$rc0_b/source.txt"
cp "$temporary/source-two" "$rc0_b/source.txt"
printf '%s' "$commit" > "$rc0_b/source-commit.txt"
expect_no_receipt "$rc0_a" "$rc0_b" 123456789 2
grep -F 'build source commit does not match the checkout' "$temporary/receipt-error" >/dev/null
rm "$rc0_b/source-commit.txt"
mkfifo "$rc0_b/source-commit.txt"
expect_no_receipt "$rc0_a" "$rc0_b" 123456789 2
grep -F 'build source commit does not match the checkout' "$temporary/receipt-error" >/dev/null
rm "$rc0_b/source-commit.txt"
printf '%s\n' "$commit" > "$rc0_b/source-commit.txt"
expect_rejection "the RC0 comparison set in the legacy profile" "$rc0_a" "$rc0_b"

printf 'malformed\n' >> "$rc0_b/rc0-armv5/SHA256SUMS"
expect_rejection "a damaged RC0 manifest" --rc0-with-lane-evidence "$rc0_a" "$rc0_b"
expect_no_receipt "$rc0_a" "$rc0_b" 123456789 2
printf 'changed SBOM\n' >> "$rc0_b/rc0-armv5/sbom.cdx.json"
rc0_manifest "$rc0_b"
expect_rejection "RC0 metadata that matches its manifest but differs" --rc0-with-lane-evidence "$rc0_a" "$rc0_b"
expect_no_receipt "$rc0_a" "$rc0_b" 123456789 2
grep -F 'artifact differs: rc0-armv5/SHA256SUMS ' "$temporary/rejection.log" >/dev/null
grep -F 'artifact differs: rc0-armv5/sbom.cdx.json ' "$temporary/rejection.log" >/dev/null

cp "$rc0_a/rc0-armv5/sbom.cdx.json" "$rc0_a/rc0-armv5/SHA256SUMS" "$rc0_b/rc0-armv5/"
printf 'changed legal source receipt\n' >> "$rc0_b/rc0-armv5/legal-files.sha256"
rc0_manifest "$rc0_b"
expect_rejection "different legal source inventories" --rc0-with-lane-evidence "$rc0_a" "$rc0_b"
grep -F 'artifact differs: rc0-armv5/legal-files.sha256 ' "$temporary/rejection.log" >/dev/null
cp "$rc0_a/rc0-armv5/legal-files.sha256" "$rc0_a/rc0-armv5/SHA256SUMS" "$rc0_b/rc0-armv5/"
rm "$rc0_b/rc0-armv5/linux.config"
expect_rejection "a missing RC0 configuration" --rc0-with-lane-evidence "$rc0_a" "$rc0_b"
cp "$rc0_a/rc0-armv5/linux.config" "$rc0_b/rc0-armv5/"
printf 'out-of-scope\n' > "$rc0_b/rc0-armv5/unlisted"
expect_rejection "extra files beside RC0 images" --rc0-with-lane-evidence "$rc0_a" "$rc0_b"

compiled_a="$temporary/compiled-a"
compiled_b="$temporary/compiled-b"
mkdir "$compiled_a" "$compiled_b"
cp "$rc0_a/source.txt" "$compiled_a/source.txt"
cp "$rc0_b/source.txt" "$compiled_b/source.txt"
for lane in "$compiled_a" "$compiled_b"; do
    head -n 3 "$rc0_a/rc0-armv5/SHA256SUMS" > "$lane/rc0-compiled-images.sha256"
done
run_receipt --compiled "$compiled_a" "$compiled_b" 123456789 2 > "$temporary/receipt"
{
    printf '%s\n' format=phantowd-rc0-compiled-image-comparison-v2 "commit=$commit" "tree=$tree" \
        run_id=123456789 run_attempt=2 lanes=one,two flashable=no installable=no qemu_qualified=no \
        comparison=sha256-manifests sha256sums=
    cat "$compiled_a/rc0-compiled-images.sha256"
} > "$temporary/expected-receipt"
cmp "$temporary/expected-receipt" "$temporary/receipt"
cp "$temporary/receipt" "$temporary/compiled-comparison"
compiled_alias="$temporary/compiled-alias"
mkdir "$compiled_alias"
cp "$compiled_b/source.txt" "$compiled_alias/source.txt"
ln "$compiled_a/rc0-compiled-images.sha256" "$compiled_alias/rc0-compiled-images.sha256"
expect_no_receipt --compiled "$compiled_a" "$compiled_alias" 123456789 2
grep -F 'compiled hash manifests share one file object' "$temporary/receipt-error" >/dev/null
expect_no_receipt --verify-candidate "$rc0_a" "$temporary/compiled-comparison" 123456789 2 one
expect_no_receipt --verify-trial "$trial" "$temporary/compiled-comparison" 123456789 2 one
expect_no_receipt --verify-mixed "$mixed" "$temporary/compiled-comparison" 123456789 2 one
expect_no_receipt "$compiled_a" "$compiled_b" 123456789 2
expect_no_receipt --compiled "$compiled_a" "$compiled_b" 123456789 1
expect_no_receipt --compiled "$compiled_a" "$compiled_b" 123456788 2
expect_no_receipt --compiled "$compiled_a" "$compiled_a/." 123456789 2
cp "$compiled_a/source.txt" "$compiled_b/source.txt"
expect_no_receipt --compiled "$compiled_a" "$compiled_b" 123456789 2
cp "$rc0_b/source.txt" "$compiled_b/source.txt"
left_manifest="$compiled_a/rc0-compiled-images.sha256"
right_manifest="$compiled_b/rc0-compiled-images.sha256"
{
    printf '%064d  zImage\n' 0
    tail -n 2 "$left_manifest"
} > "$right_manifest"
expect_no_receipt --compiled "$compiled_a" "$compiled_b" 123456789 2
grep -F 'hashes differ' "$temporary/receipt-error" >/dev/null
sed 's/rootfs\.ext2/..\/rootfs.ext2/' "$left_manifest" > "$right_manifest"
expect_no_receipt --compiled "$compiled_a" "$compiled_b" 123456789 2
grep -F 'missing or malformed' "$temporary/receipt-error" >/dev/null
tac "$left_manifest" > "$right_manifest"
expect_no_receipt --compiled "$compiled_a" "$compiled_b" 123456789 2
cp "$left_manifest" "$right_manifest"
truncate -s -1 "$right_manifest"
expect_no_receipt --compiled "$compiled_a" "$compiled_b" 123456789 2
cat "$left_manifest" "$left_manifest" > "$right_manifest"
expect_no_receipt --compiled "$compiled_a" "$compiled_b" 123456789 2
rm "$right_manifest"
ln -s "$left_manifest" "$right_manifest"
expect_no_receipt --compiled "$compiled_a" "$compiled_b" 123456789 2
rm "$right_manifest"
expect_no_receipt --compiled "$compiled_a" "$compiled_b" 123456789 2

echo "Reproducible artifact comparator tests passed."
