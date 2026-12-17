# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

BEGIN {
    native_fallback = mode == "verify-native-trial-native-fallback-approval"
    native = mode == "verify-native-trial-preparation-boot" || mode == "verify-native-trial-first-boot-deadline" ||
        mode == "verify-native-trial-fallback-approval" || native_fallback
    approval = mode == "verify-trial-fallback-approval" || mode == "verify-native-trial-fallback-approval" || native_fallback
    deadline = mode == "verify-trial-first-boot-deadline" || mode == "verify-native-trial-first-boot-deadline" || approval
    strict = mode == "verify-trial-preparation-boot" || deadline || native
    expected[1] = "PHANTOWD_UPDATE_TRIAL_EXT4 status=verified short_write=verified enospc=verified intent=verified diagnostic=verified normal_unmount=true"
    expected[2] = "PHANTOWD_UPDATE_TRIAL_BOOT_SEED persisted=boot-observed reset=awaited"
    expected[3] = "PHANTOWD_UPDATE_TRIAL_GUEST_RESET kill=SIGKILL same_ext4=true"
    expected[4] = "PHANTOWD_UPDATE_TRIAL_BOOT_REOPEN original_boot=retained replay=refused review=boot-mismatch fallback=confirmed normal_unmount=true"
    expected[5] = "PHANTOWD_REVISIONSTORE_MEDIA_COMPLETE base_unchanged=true authority=false scope=qemu-only"
    audit = "PHANTOWD_UPDATE_TRIAL_BOOT_AUDIT fallback=retained current_boot=different review=required normal_unmount=true"
    proof[1] = "Unobserved candidate: fallback reader verified the preparation format before trial staging."
    proof[2] = "Unobserved candidate: review distinguished the running preparation boot from an unrecorded candidate."
    proofs = 2
    if (approval) {
        proof[++proofs] = "Fallback publication interrupted after rename retained its intent and withheld confirmation."
        phase[proofs] = 3
        proof[++proofs] = "Fallback publication recovered from an independent receipt and fresh readiness on the same boot."
        phase[proofs] = 3
    }
    if (deadline) {
        proof[++proofs] = "Unobserved candidate: the later kernel recorded deadline review without a candidate boot."
        phase[proofs] = 3
    }
    proof[++proofs] = "Unobserved candidate: fallback confirmed on a distinct boot after rejecting stale health."
    phase[proofs] = 3
    if (approval) {
        proof[++proofs] = "Read-only reboot retained the interrupted fallback publication and still refused confirmation."
        phase[proofs] = 4
        proof[++proofs] = "A new boot could not reuse the previous fallback publication receipt."
        phase[proofs] = 4
    }
    proof[++proofs] = "Unobserved candidate: read-only reboot preserved the fallback confirmation and required review."
    phase[proofs] = 4
    phase[1] = 1
    phase[2] = 1
}
{ sub(/\r$/, "") }
native && /^VFS: Mounted root / {
    roots++
    filesystem = roots <= 2 || native_fallback ? "squashfs" : "ext2"
    if ($0 != "VFS: Mounted root (" filesystem " filesystem) readonly on device 8:0." ||
        roots > 4 || seen != (roots <= 2 ? roots - 1 : roots == 3 ? 3 : 4)) refused = 1
}
strict && (/^[[:space:]]*journal_reboot_qemu_linux_test[.]go:[0-9]+: Unobserved candidate: (fallback reader|review distinguished|fallback confirmed on|read-only reboot)/ ||
           (deadline && /^[[:space:]]*journal_reboot_qemu_linux_test[.]go:[0-9]+: Unobserved candidate: the later kernel/) ||
           (approval && /^[[:space:]]*journal_reboot_qemu_linux_test[.]go:[0-9]+: (Fallback publication |Read-only reboot retained the interrupted fallback |A new boot could not reuse )/)) {
    line = $0
    sub(/^[[:space:]]*journal_reboot_qemu_linux_test[.]go:[0-9]+: /, "", line)
    if (line != proof[++proved] || seen != phase[proved] || audited) refused = 1
}
/^PHANTOWD_(UPDATE_TRIAL_(EXT4 |BOOT_SEED |GUEST_RESET |BOOT_REOPEN |BOOT_AUDIT )|REVISIONSTORE_MEDIA_COMPLETE )/ {
    if ($0 == audit && seen == 4 && !audited) audited = 1
    else if ($0 != expected[++seen]) refused = 1
}
/--- (FAIL|SKIP):|^FAIL$|Kernel panic|WARNING: DATA RACE/ { refused = 1 }
NF { last = $0 }
END {
    if ((mode != "verify-trial" && !audited) || (strict && proved != proofs) || (native && roots != 4)) refused = 1
    exit !(seen == 5 && !refused && last == expected[5])
}
