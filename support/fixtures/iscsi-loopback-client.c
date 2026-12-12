/* SPDX-License-Identifier: Apache-2.0 */
/* SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors */
/* Test-only glue around upstream libiscsi, never a product initiator. */
#define _DEFAULT_SOURCE
#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <unistd.h>
#include <iscsi.h>
#include <scsi-lowlevel.h>
#include "lio-lun-set.h"

#define TARGET "iqn.2026-10.invalid.phantowd:lio-fixture"
#define INITIATOR "iqn.2026-10.invalid.phantowd:client"
#define FOREIGN "iqn.2026-10.invalid.phantowd:foreign"
#define PEER "iqn.2026-10.invalid.phantowd:peer"
#define PORTAL "127.0.0.1:3260"
#define USER "fixture"
#define SECRET "synthetic-chap-only-2026"
#define ROTATED "synthetic-rotated-only-2026"
#define TARGET_USER "fixture-target"
#define TARGET_SECRET "synthetic-outbound-only-2026"
#define PEER_USER "fixture-peer"
#define PEER_SECRET "synthetic-peer-only-2026"
#define BLOCK 512
#define SECOND_BLOCK 4096

static int failed(struct iscsi_context *ctx, const char *stage)
{
    /* Never print the library error, URL, configfs or credential fields. */
    fprintf(stderr, "PHANTOWD_LIO_CLIENT_ERROR stage=%s\n", stage);
    if (ctx != NULL)
        iscsi_destroy_context(ctx);
    return 1;
}

static int read_exact(struct iscsi_context *ctx, unsigned long long lba,
                      const unsigned char expected[BLOCK])
{
    struct scsi_task *task = iscsi_read16_sync(ctx, 0, lba, BLOCK, BLOCK,
                                               0, 0, 0, 0, 0);
    int valid = task != NULL && task->status == SCSI_STATUS_GOOD &&
                task->datain.size == BLOCK && task->datain.data != NULL &&
                memcmp(task->datain.data, expected, BLOCK) == 0;
    if (task != NULL)
        scsi_free_scsi_task(task);
    return valid;
}

struct pending_login {
    int done;
    int status;
};

static void pending_login_done(struct iscsi_context *ctx, int status,
                               void *data, void *opaque)
{
    struct pending_login *login = opaque;
    (void)ctx;
    (void)data;
    login->done = 1;
    login->status = status;
}

static int socket_cookie(int fd, uint64_t *cookie)
{
    socklen_t size = sizeof(*cookie);
    return getsockopt(fd, SOL_SOCKET, SO_COOKIE, cookie, &size) == 0 &&
           size == sizeof(*cookie) && *cookie != 0;
}

static const char *login_across_idle_refusal(struct iscsi_context *ctx,
                                             struct pending_login *login)
{
    unsigned char header[48];
    int fd = iscsi_get_fd(ctx), attempt;
    uint64_t original, resumed;
    struct pollfd socket = {.fd = fd, .events = POLLOUT};
    FILE *ready;

    if (!socket_cookie(fd, &original) || iscsi_login_async(ctx, pending_login_done, login) != 0 ||
        poll(&socket, 1, 1000) != 1 || socket.revents != POLLOUT || iscsi_service(ctx, POLLOUT) != 0)
        return "pending-login-send";

    /* Observe the target's security-stage reply without consuming it or
       sending the next authentication message. The target has selected the
       normal TPG and holds its negotiation semaphore at this point. */
    for (attempt = 0; attempt < 30; attempt++) {
        if (recv(fd, header, sizeof(header), MSG_PEEK | MSG_DONTWAIT) == sizeof(header))
            break;
        poll(NULL, 0, 100);
    }
    if (attempt == 30 || header[0] != 0x23 || (header[1] & 0x8c) != 0 || header[36] != 0 || header[37] != 0)
        return "pending-login-response";
    ready = fopen("/run/phantowd-lio/pending-login-ready", "wx");
    if (ready == NULL || fclose(ready) != 0)
        return "pending-login-ready";
    for (attempt = 0; attempt < 50; attempt++) {
        if (access("/run/phantowd-lio/pending-login-resume", F_OK) == 0)
            break;
        poll(NULL, 0, 100);
    }
    if (attempt == 50)
        return "pending-login-resume";

    for (attempt = 0; attempt < 50 && !login->done; attempt++) {
        int events;
        socket.events = iscsi_which_events(ctx);
        events = poll(&socket, 1, 100);
        if (events < 0 || iscsi_service(ctx, events ? socket.revents : 0) != 0)
            return "pending-login-service";
    }
    if (!login->done || login->status != SCSI_STATUS_GOOD || !iscsi_is_logged_in(ctx) ||
        !socket_cookie(iscsi_get_fd(ctx), &resumed) || resumed != original)
        return "pending-original-login";
    return NULL;
}

static int refused_status(const char *error, const char *mode)
{
    const char *number;
    char *end;
    long observed, expected;
    /* Exact pinned libiscsi verification failures, not TCP/timeout failures. */
    if (error != NULL && !strcmp(mode, "mutual-target-wrong"))
        return !strcmp(error, "Authentication failed. Invalid CHAP_R response from the target");
    if (error != NULL && !strcmp(mode, "mutual-user-wrong"))
        return !strcmp(error, "Failed to log in to target. Wrong CHAP targetname received: " TARGET_USER);
    if (error == NULL ||
        strncmp(error, "Failed to log in to target. Status:", 34) != 0)
        return 0;
    number = strrchr(error, '(');
    if (number == NULL || number[1] < '0' || number[1] > '9')
        return 0;
    observed = strtol(number + 1, &end, 10);
    if (end[0] != ')' || end[1] != '\0')
        return 0;
    /* Pinned LIO: authentication failed, target forbidden, unavailable TPG. */
    expected = !strcmp(mode, "foreign") ? 0x0202 :
               (!strcmp(mode, "disabled") || !strcmp(mode, "idle-disabled")) ? 0x0301 : 0x0201;
    return observed == expected;
}

/* Fixed two-backing qualification, not a caller-selected LUN/device API. */
static int multiple_ready(struct iscsi_context *ctx, int lun)
{
    struct scsi_task *task = iscsi_testunitready_sync(ctx, lun);
    int valid;
    if (task != NULL && task->status == SCSI_STATUS_CHECK_CONDITION &&
        task->sense.key == SCSI_SENSE_UNIT_ATTENTION) {
        scsi_free_scsi_task(task);
        task = iscsi_testunitready_sync(ctx, lun);
    }
    valid = task != NULL && task->status == SCSI_STATUS_GOOD;
    if (task != NULL)
        scsi_free_scsi_task(task);
    return valid;
}

static int multiple_capacity(struct iscsi_context *ctx, int lun, int block,
                             unsigned long long last)
{
    struct scsi_task *task = iscsi_readcapacity16_sync(ctx, lun);
    struct scsi_readcapacity16 *capacity;
    int valid = 0;
    if (task != NULL && task->status == SCSI_STATUS_GOOD) {
        capacity = scsi_datain_unmarshall(task);
        valid = capacity != NULL && capacity->returned_lba == last &&
                capacity->block_length == (unsigned int)block;
    }
    if (task != NULL)
        scsi_free_scsi_task(task);
    return valid;
}

static int multiple_read(struct iscsi_context *ctx, int lun, unsigned long long lba,
                         const unsigned char *expected, int block)
{
    struct scsi_task *task = iscsi_read16_sync(ctx, lun, lba, block, block,
                                             0, 0, 0, 0, 0);
    int valid = task != NULL && task->status == SCSI_STATUS_GOOD &&
                task->datain.size == block && task->datain.data != NULL &&
                memcmp(task->datain.data, expected, (size_t)block) == 0;
    if (task != NULL)
        scsi_free_scsi_task(task);
    return valid;
}

static int multiple_write(struct iscsi_context *ctx, int lun,
                          unsigned char *data, int block, int readonly)
{
    struct scsi_task *task = iscsi_write16_sync(ctx, lun, 1, data, block, block,
                                              0, 0, 0, 0, 0);
    int valid = task != NULL && (readonly ?
        task->status == SCSI_STATUS_CHECK_CONDITION &&
        task->sense.key == SCSI_SENSE_DATA_PROTECTION &&
        task->sense.ascq == SCSI_SENSE_ASCQ_WRITE_PROTECTED :
        task->status == SCSI_STATUS_GOOD);
    if (task != NULL)
        scsi_free_scsi_task(task);
    return valid;
}

static const char *multiple_luns(struct iscsi_context *ctx, const char *mode)
{
    int peer = !strcmp(mode, "multi-peer"), second = peer ? 3 : 1;
    int checked = !strcmp(mode, "multi-primary-check"), valid;
    struct scsi_task *task;
    struct scsi_reportluns_list *list;
    unsigned char first_seed[BLOCK] = {0}, first_written[BLOCK];
    unsigned char second_seed[SECOND_BLOCK] = {0}, second_written[SECOND_BLOCK];
    unsigned char denied[SECOND_BLOCK];
    memcpy(first_seed, "PHANTOWD-LIO-SEED", sizeof("PHANTOWD-LIO-SEED") - 1);
    memcpy(second_seed, "PHANTOWD-LIO-SECOND", sizeof("PHANTOWD-LIO-SECOND") - 1);
    memset(first_written, 'B', sizeof(first_written));
    memset(second_written, checked ? 'D' : 0, sizeof(second_written));
    memset(denied, 'C', sizeof(denied));
    if (!multiple_ready(ctx, 0))
        return "multi-ready-first";
    if (!multiple_ready(ctx, second))
        return "multi-ready-second";
    task = iscsi_reportluns_sync(ctx, 0, 256);
    valid = 0;
    if (task != NULL && task->status == SCSI_STATUS_GOOD) {
        list = scsi_datain_unmarshall(task);
        valid = list != NULL && fixture_lun_set_matches(list->luns, list->num, (uint16_t)second);
    }
    if (task != NULL)
        scsi_free_scsi_task(task);
    if (!valid)
        return "multi-report-luns";
    if (!multiple_capacity(ctx, 0, BLOCK, 65535))
        return "multi-capacity-first";
    if (!multiple_capacity(ctx, second, SECOND_BLOCK, 2047))
        return "multi-capacity-second";
    if (!multiple_read(ctx, 0, 0, first_seed, BLOCK) ||
        !multiple_read(ctx, 0, 1, first_written, BLOCK))
        return "multi-data-first";
    if (!multiple_read(ctx, second, 0, second_seed, SECOND_BLOCK) ||
        !multiple_read(ctx, second, 1, second_written, SECOND_BLOCK))
        return "multi-data-second";
    /* Missing ACL mapping must be a SCSI LUN refusal, not connectivity loss. */
    task = iscsi_read16_sync(ctx, peer ? 1 : 3, 0, BLOCK, BLOCK, 0, 0, 0, 0, 0);
    valid = task != NULL && task->status == SCSI_STATUS_CHECK_CONDITION &&
            task->sense.key == SCSI_SENSE_ILLEGAL_REQUEST &&
            task->sense.ascq == SCSI_SENSE_ASCQ_LOGICAL_UNIT_NOT_SUPPORTED;
    if (task != NULL)
        scsi_free_scsi_task(task);
    if (!valid)
        return "multi-ungranted-lun";
    if (!multiple_write(ctx, 0, peer ? denied : first_written, BLOCK, peer))
        return "multi-write-first";
    if (peer)
        memset(second_written, 'D', sizeof(second_written));
    if (!multiple_write(ctx, second, peer ? second_written : denied, SECOND_BLOCK, !peer))
        return "multi-write-second";
    if (!multiple_read(ctx, 0, 0, first_seed, BLOCK) ||
        !multiple_read(ctx, 0, 1, first_written, BLOCK) ||
        !multiple_read(ctx, second, 0, second_seed, SECOND_BLOCK) ||
        !multiple_read(ctx, second, 1, second_written, SECOND_BLOCK))
        return "multi-data-isolation";
    return NULL;
}

static int flush_checkpoint(struct iscsi_context *ctx, int lun)
{
    /* A zero LBA and block count flush the whole backing. Wait for completion. */
    struct scsi_task *task = iscsi_synchronizecache10_sync(ctx, lun, 0, 0, 0, 0);
    int valid = task != NULL && task->status == SCSI_STATUS_GOOD &&
                task->residual_status == SCSI_RESIDUAL_NO_RESIDUAL && task->residual == 0;
    if (task != NULL)
        scsi_free_scsi_task(task);
    return valid;
}

static const char *owned_target(struct iscsi_context *ctx, int restored, int archive_stage)
{
    struct scsi_task *task;
    struct scsi_reportluns_list *list;
    unsigned char first[BLOCK], second[SECOND_BLOCK];
    int valid = 0;
    if (!multiple_ready(ctx, 0) || !multiple_ready(ctx, 7))
        return "owned-ready";
    task = iscsi_reportluns_sync(ctx, 0, 256);
    if (task != NULL && task->status == SCSI_STATUS_GOOD) {
        list = scsi_datain_unmarshall(task);
        valid = list != NULL && fixture_owned_lun_set_matches(list->luns, list->num);
    }
    if (task != NULL)
        scsi_free_scsi_task(task);
    if (!valid || !multiple_capacity(ctx, 0, BLOCK, 7) || !multiple_capacity(ctx, 7, SECOND_BLOCK, 1))
        return "owned-roster-capacity";
    if (restored) {
        memset(first, 'R', sizeof(first));
        memset(second, 'S', sizeof(second));
        if (!multiple_read(ctx, 0, 0, first, BLOCK) || !multiple_read(ctx, 7, 0, second, SECOND_BLOCK))
            return "restored-lun-checkpoint";
    }
    if (archive_stage)
        return NULL;
    memset(first, 'X', sizeof(first));
    memset(second, 'Y', sizeof(second));
    if (!multiple_write(ctx, 0, first, BLOCK, 0) || !multiple_write(ctx, 7, second, SECOND_BLOCK, 0) ||
        !multiple_read(ctx, 0, 1, first, BLOCK) || !multiple_read(ctx, 7, 1, second, SECOND_BLOCK))
        return "owned-data";
    return NULL;
}

static const char *owned_readonly_peer(struct iscsi_context *ctx)
{
    struct scsi_task *task;
    struct scsi_reportluns_list *list;
    unsigned char expected[BLOCK], denied[BLOCK];
    int valid = 0;
    memset(expected, 'X', sizeof(expected));
    memset(denied, 'Z', sizeof(denied));
    if (!multiple_ready(ctx, 0))
        return "owned-peer-ready";
    task = iscsi_reportluns_sync(ctx, 0, 256);
    if (task != NULL && task->status == SCSI_STATUS_GOOD) {
        list = scsi_datain_unmarshall(task);
        valid = list != NULL && list->num == 1 && list->luns[0] == 0;
    }
    if (task != NULL)
        scsi_free_scsi_task(task);
    if (!valid || !multiple_capacity(ctx, 0, BLOCK, 7) ||
        !multiple_read(ctx, 0, 1, expected, BLOCK) ||
        !multiple_write(ctx, 0, denied, BLOCK, 1) ||
        !multiple_read(ctx, 0, 1, expected, BLOCK))
        return "owned-peer-readonly";
    /* A real SCSI refusal, not a TCP/authentication/timeout failure. */
    task = iscsi_read16_sync(ctx, 7, 1, SECOND_BLOCK, SECOND_BLOCK, 0, 0, 0, 0, 0);
    valid = task != NULL && task->status == SCSI_STATUS_CHECK_CONDITION &&
            task->sense.key == SCSI_SENSE_ILLEGAL_REQUEST &&
            task->sense.ascq == SCSI_SENSE_ASCQ_LOGICAL_UNIT_NOT_SUPPORTED;
    if (task != NULL)
        scsi_free_scsi_task(task);
    return valid ? NULL : "owned-peer-ungranted";
}

static const char *cooling_read(struct iscsi_context *ctx, uint64_t original_cookie)
{
    uint64_t cookie;
    struct scsi_task *task;
    int blocked;

    if (!socket_cookie(iscsi_get_fd(ctx), &cookie) || cookie != original_cookie ||
        iscsi_set_timeout(ctx, 2) != 0)
        return "cooling-read-session";
    task = iscsi_read16_sync(ctx, 0, 1, BLOCK, BLOCK, 0, 0, 0, 0, 0);
    /* A waitqueue timeout covers a submitted PDU; an outqueue timeout does not. */
    blocked = task != NULL && task->status == SCSI_STATUS_TIMEOUT &&
              !strcmp(iscsi_get_error(ctx), "command timed out from waitqueue");
    if (task != NULL)
        scsi_free_scsi_task(task);
    if (!blocked || !socket_cookie(iscsi_get_fd(ctx), &cookie) || cookie != original_cookie)
        return "cooling-read-not-blocked";
    if (puts("PHANTOWD_LIO_HELD_READ_BLOCKED") == EOF || fflush(stdout) != 0)
        return "cooling-read-report";
    return NULL;
}

static const char *advance_owned_checkpoint(struct iscsi_context *ctx, unsigned char *first,
                                            unsigned char *second, const unsigned char values[2],
                                            int flush)
{
    if (!multiple_read(ctx, 0, 1, first, BLOCK) || !multiple_read(ctx, 7, 1, second, SECOND_BLOCK))
        return "owned-session-same-read";
    memset(first, values[0], BLOCK);
    memset(second, values[1], SECOND_BLOCK);
    if (!multiple_write(ctx, 0, first, BLOCK, 0) || !multiple_write(ctx, 7, second, SECOND_BLOCK, 0))
        return "owned-session-same-write";
    if (flush && (!flush_checkpoint(ctx, 0) || !flush_checkpoint(ctx, 7)))
        return "owned-session-checkpoint-flush";
    if (!multiple_read(ctx, 0, 1, first, BLOCK) || !multiple_read(ctx, 7, 1, second, SECOND_BLOCK))
        return "owned-session-readback";
    return NULL;
}

static const char *wait_owned_command(struct iscsi_context *ctx, char *command)
{
    char line[2];
    size_t used = 0;

    /* A target can send NOP-In while the parent is working on another service. */
    while (used < sizeof(line)) {
        struct pollfd ready[] = {
            {.fd = iscsi_get_fd(ctx), .events = iscsi_which_events(ctx)},
            {.fd = STDIN_FILENO, .events = POLLIN},
        };
        int events = poll(ready, 2, 1000);
        ssize_t count;

        if (events < 0) {
            if (errno == EINTR)
                continue;
            return "owned-session-poll";
        }
        if (iscsi_service(ctx, ready[0].revents) < 0 || !iscsi_is_logged_in(ctx))
            return "owned-session-service";
        if (!(ready[1].revents & POLLIN)) {
            if (ready[1].revents)
                return "owned-session-command";
            continue;
        }
        count = read(STDIN_FILENO, &line[used], sizeof(line) - used);
        if (count < 0 && errno == EINTR)
            continue;
        if (count <= 0)
            return "owned-session-command";
        used += (size_t)count;
    }
    if (line[1] != '\n')
        return "owned-session-command";
    *command = line[0];
    return NULL;
}

/* One live context, no reconnect. The parent controls only fixed test commands. */
static const char *owned_session(struct iscsi_context *ctx, int repeated, int archive_stage, int cooling)
{
    static const unsigned char written[][2] = {{'Z', 'W'}, {'Q', 'R'}};
    static const unsigned char archive[][2] = {{0, 0}, {'Z', 'W'}, {'U', 'V'}, {'Q', 'R'}};
    static const unsigned char full_volume[2] = {'D', 'E'};
    char command;
    const char *stage;
    unsigned char first[BLOCK], second[SECOND_BLOCK];
    int round, rounds = repeated && !cooling ? 2 : 1;
    uint64_t original_cookie = 0;
    if ((repeated || cooling) && !socket_cookie(iscsi_get_fd(ctx), &original_cookie))
        return "owned-session-original-socket";
    memset(first, archive_stage ? archive[archive_stage - 1][0] : 'X', sizeof(first));
    memset(second, archive_stage ? archive[archive_stage - 1][1] : 'Y', sizeof(second));
    if (puts("PHANTOWD_LIO_HELD_READY") == EOF || fflush(stdout) != 0)
        return "owned-session-ready";
    for (round = 0; round < rounds; ++round) {
        stage = wait_owned_command(ctx, &command);
        if (stage != NULL)
            return stage;
        if (round == 1 && command == 'V') {
            uint64_t cookie;
            if (!socket_cookie(iscsi_get_fd(ctx), &cookie) || cookie != original_cookie)
                return "full-volume-original-socket";
            stage = advance_owned_checkpoint(ctx, first, second, full_volume, 1);
            if (stage != NULL)
                return stage;
            if (!socket_cookie(iscsi_get_fd(ctx), &cookie) || cookie != original_cookie)
                return "full-volume-replaced-socket";
            if (puts("PHANTOWD_LIO_HELD_FULL_WRITE_FLUSHED") == EOF || fflush(stdout) != 0)
                return "full-volume-report";
            stage = wait_owned_command(ctx, &command);
            if (stage != NULL)
                return stage;
        }
        if (command != 'C')
            return "owned-session-command";
        stage = advance_owned_checkpoint(ctx, first, second, archive_stage ? archive[archive_stage] : written[round],
                                         archive_stage != 0);
        if (stage != NULL)
            return stage;
        if (puts("PHANTOWD_LIO_HELD_IO_READY") == EOF || fflush(stdout) != 0)
            return "owned-session-report";
    }
    if (cooling) {
        stage = wait_owned_command(ctx, &command);
        if (stage != NULL)
            return stage;
        if (command != 'B')
            return "cooling-read-command";
        stage = cooling_read(ctx, original_cookie);
        if (stage != NULL)
            return stage;
    }
    stage = wait_owned_command(ctx, &command);
    if (stage != NULL)
        return stage;
    if (repeated && !cooling && command == 'U') {
        static const unsigned char after_disable[2] = {'J', 'K'};
        uint64_t cookie;
        if (!socket_cookie(iscsi_get_fd(ctx), &cookie) || cookie != original_cookie)
            return "samba-disable-original-socket";
        stage = advance_owned_checkpoint(ctx, first, second, after_disable, 1);
        if (stage != NULL)
            return stage;
        if (!socket_cookie(iscsi_get_fd(ctx), &cookie) || cookie != original_cookie)
            return "samba-disable-replaced-socket";
        if (puts("PHANTOWD_LIO_HELD_AFTER_SAMBA_DISABLE_FLUSHED") == EOF || fflush(stdout) != 0)
            return "samba-disable-report";
        stage = wait_owned_command(ctx, &command);
        if (stage != NULL)
            return stage;
    }
    if (command != 'L')
        return "owned-session-logout-command";
    return NULL;
}

int main(int argc, char **argv)
{
    const char *mode;
    struct iscsi_context *ctx;
    struct scsi_task *task;
    struct scsi_readcapacity16 *capacity;
    unsigned char seed[BLOCK] = {0}, written[BLOCK], denied[BLOCK];
    int refusal, login, write_ok;
    int peer, mutual, rotated, held, restored, network, network_rotated, archive_stage = 0;
    int cooling;
    struct pending_login pending = {0};
    unsigned char entropy[32];
    if (argc != 2)
        return failed(NULL, "arguments");
    mode = argv[1];
    if (!strcmp(mode, "network-archive-seed"))
        archive_stage = 1;
    else if (!strcmp(mode, "network-archive-candidate"))
        archive_stage = 2;
    else if (!strcmp(mode, "network-archive-fallback"))
        archive_stage = 3;
    restored = archive_stage || !strcmp(mode, "network-restored-owned-hold");
    network_rotated = !strcmp(mode, "network-rotation-new");
    cooling = !strcmp(mode, "network-owned-cooling-hold");
    network = restored || cooling || !strcmp(mode, "network-owned-hold") ||
              network_rotated || !strcmp(mode, "network-rotation-old");
    if (strcmp(mode, "rw") && strcmp(mode, "ro") && strcmp(mode, "check") &&
        strcmp(mode, "wrong") && strcmp(mode, "none") && strcmp(mode, "foreign") &&
        strcmp(mode, "hold") && strcmp(mode, "disabled") && strcmp(mode, "reenabled") &&
        strcmp(mode, "idle-disabled") && strcmp(mode, "idle-reenabled") && strcmp(mode, "idle-pending") &&
        strcmp(mode, "mutual") && strcmp(mode, "mutual-target-wrong") &&
        strcmp(mode, "mutual-user-wrong") && strcmp(mode, "mutual-inbound-wrong") &&
        strcmp(mode, "mutual-oneway") && strcmp(mode, "mutual-oneway-refused") && strcmp(mode, "rotated") &&
        strcmp(mode, "rotated-old") && strcmp(mode, "primary-hold") &&
        strcmp(mode, "peer-ro-hold") && strcmp(mode, "peer-cross") &&
        strcmp(mode, "multi-primary") && strcmp(mode, "multi-peer") &&
        strcmp(mode, "multi-primary-check") && strcmp(mode, "credential-chap") &&
        strcmp(mode, "credential-mutual") && strcmp(mode, "owned-target") &&
        strcmp(mode, "owned-peer-ro") && strcmp(mode, "owned-peer-cross") && strcmp(mode, "owned-hold") &&
        !network)
        return failed(NULL, "mode");
    /* No fixed seed or pre-initialization urandom use in authentication tests. */
    if (getrandom(entropy, sizeof(entropy), GRND_NONBLOCK) != sizeof(entropy))
        return failed(NULL, "entropy");
    refusal = !strcmp(mode, "wrong") || !strcmp(mode, "none") ||
              !strcmp(mode, "foreign") || !strcmp(mode, "disabled") || !strcmp(mode, "idle-disabled") ||
              !strcmp(mode, "mutual-target-wrong") || !strcmp(mode, "mutual-user-wrong") ||
              !strcmp(mode, "mutual-inbound-wrong") || !strcmp(mode, "rotated-old") ||
              !strcmp(mode, "peer-cross") || !strcmp(mode, "owned-peer-cross") ||
              !strcmp(mode, "mutual-oneway-refused") || !strcmp(mode, "network-rotation-old");
    peer = !strcmp(mode, "peer-ro-hold") || !strcmp(mode, "peer-cross") || !strcmp(mode, "multi-peer") ||
           !strcmp(mode, "owned-peer-ro") || !strcmp(mode, "owned-peer-cross");
    rotated = !strcmp(mode, "rotated") || !strcmp(mode, "primary-hold") ||
              !strcmp(mode, "multi-primary") || !strcmp(mode, "multi-primary-check");
    mutual = !strncmp(mode, "mutual", 6) && strcmp(mode, "mutual-oneway") && strcmp(mode, "mutual-oneway-refused");
    mutual = mutual || rotated || !strcmp(mode, "rotated-old") || !strcmp(mode, "credential-mutual");
    held = !strcmp(mode, "primary-hold") || !strcmp(mode, "peer-ro-hold");
    ctx = iscsi_create_context(!strcmp(mode, "foreign") ? FOREIGN : peer ? PEER : INITIATOR);
    if (ctx == NULL)
        return failed(NULL, "context");
    iscsi_set_log_level(ctx, 0);
    iscsi_set_noautoreconnect(ctx, 1);
    iscsi_set_reconnect_max_retries(ctx, 0);
    iscsi_set_tcp_user_timeout(ctx, 5000);
    if (iscsi_set_timeout(ctx, !strcmp(mode, "idle-pending") ? 15 : 5) != 0 ||
        iscsi_set_targetname(ctx, TARGET) != 0 ||
        iscsi_set_session_type(ctx, ISCSI_SESSION_NORMAL) != 0)
        return failed(ctx, "setup");
    if (strcmp(mode, "none") &&
        iscsi_set_initiator_username_pwd(ctx, peer && strcmp(mode, "peer-cross") && strcmp(mode, "owned-peer-cross") ? PEER_USER : USER,
            (!strcmp(mode, "wrong") || !strcmp(mode, "mutual-inbound-wrong")) ? "deliberately-wrong" :
            (rotated || network_rotated || !strcmp(mode, "peer-cross")) ? ROTATED : !strcmp(mode, "owned-peer-cross") ? SECRET : peer ? PEER_SECRET : SECRET) != 0)
        return failed(ctx, "auth-setup");
    if (mutual && iscsi_set_target_username_pwd(ctx,
            !strcmp(mode, "mutual-user-wrong") ? "wrong-target-user" : TARGET_USER,
            !strcmp(mode, "mutual-target-wrong") ? "deliberately-wrong" : TARGET_SECRET) != 0)
        return failed(ctx, "target-auth-setup");
    /* A network failure must not be accepted as authentication refusal. */
    if (iscsi_connect_sync(ctx, network ? "192.0.2.1:3260" : PORTAL) != 0)
        return failed(ctx, "tcp-connect");
    if (!strcmp(mode, "idle-pending")) {
        const char *stage = login_across_idle_refusal(ctx, &pending);
        if (stage != NULL)
            return failed(ctx, stage);
        login = 0;
    } else {
        login = iscsi_login_sync(ctx);
    }
    if (refusal) {
        const char *error = iscsi_get_error(ctx);
        if (login == 0 || iscsi_is_logged_in(ctx) || !refused_status(error, mode))
            return failed(ctx, "login-refusal");
        if (iscsi_destroy_context(ctx) != 0)
            return failed(NULL, "refusal-close");
        printf("PHANTOWD_LIO_CLIENT_READY case=%s\n", mode);
        return 0;
    }
    if (login != 0 || !iscsi_is_logged_in(ctx)) {
        return failed(ctx, "login");
    }
    if (network_rotated) {
        unsigned char first[BLOCK], second[SECOND_BLOCK];
        const char *stage = owned_target(ctx, 1, 1);
        if (stage != NULL)
            return failed(ctx, stage);
        memset(first, 'Z', sizeof(first));
        memset(second, 'W', sizeof(second));
        if (!multiple_read(ctx, 0, 1, first, BLOCK) || !multiple_read(ctx, 7, 1, second, SECOND_BLOCK))
            return failed(ctx, "rotated-lun-checkpoint");
        goto logout;
    }
    if (!strcmp(mode, "owned-target") || !strcmp(mode, "owned-hold") || network) {
        const char *stage = owned_target(ctx, restored, archive_stage);
        if (stage != NULL)
            return failed(ctx, stage);
        if (strcmp(mode, "owned-target") && (stage = owned_session(ctx, network && !restored, archive_stage, cooling)) != NULL)
            return failed(ctx, stage);
        goto logout;
    }
    if (!strcmp(mode, "owned-peer-ro")) {
        const char *stage = owned_readonly_peer(ctx);
        if (stage != NULL)
            return failed(ctx, stage);
        goto logout;
    }
    /* Typed credential installation proof has no data LUN or SCSI commands. */
    if (!strcmp(mode, "credential-chap") || !strcmp(mode, "credential-mutual"))
        goto logout;
    if (!strncmp(mode, "multi-", 6)) {
        const char *stage = multiple_luns(ctx, mode);
        if (stage != NULL)
            return failed(ctx, stage);
        goto logout;
    }
    /* Consume at most one expected initial SCSI Unit Attention, not I/O errors. */
    task = iscsi_testunitready_sync(ctx, 0);
    if (task != NULL && task->status == SCSI_STATUS_CHECK_CONDITION &&
        task->sense.key == SCSI_SENSE_UNIT_ATTENTION) {
        scsi_free_scsi_task(task);
        task = iscsi_testunitready_sync(ctx, 0);
    }
    if (task == NULL || task->status != SCSI_STATUS_GOOD) {
        if (task != NULL)
            scsi_free_scsi_task(task);
        return failed(ctx, "unit-ready");
    }
    scsi_free_scsi_task(task);
    task = iscsi_readcapacity16_sync(ctx, 0);
    if (task == NULL || task->status != SCSI_STATUS_GOOD) {
        if (task != NULL)
            scsi_free_scsi_task(task);
        return failed(ctx, "capacity-status");
    }
    capacity = scsi_datain_unmarshall(task);
    if (capacity == NULL || capacity->returned_lba != 65535 ||
        capacity->block_length != BLOCK) {
        scsi_free_scsi_task(task);
        return failed(ctx, "capacity-value");
    }
    scsi_free_scsi_task(task);
    memcpy(seed, "PHANTOWD-LIO-SEED", sizeof("PHANTOWD-LIO-SEED") - 1);
    memset(written, 'B', BLOCK);
    memset(denied, 'C', BLOCK);
    if (!read_exact(ctx, 0, seed))
        return failed(ctx, "retained-seed");
    if (!strcmp(mode, "rw") || !strcmp(mode, "primary-hold")) {
        /* FILEIO uses O_DSYNC with write cache disabled; FUA is not advertised. */
        task = iscsi_write16_sync(ctx, 0, 1, written, BLOCK, BLOCK, 0, 0, 0, 0, 0);
        write_ok = task != NULL && task->status == SCSI_STATUS_GOOD;
        if (task != NULL)
            scsi_free_scsi_task(task);
        if (!write_ok)
            return failed(ctx, "write");
    } else if (!strcmp(mode, "ro") || !strcmp(mode, "peer-ro-hold")) {
        task = iscsi_write16_sync(ctx, 0, 1, denied, BLOCK, BLOCK, 0, 0, 0, 0, 0);
        write_ok = task != NULL && task->status == SCSI_STATUS_CHECK_CONDITION &&
                   task->sense.key == SCSI_SENSE_DATA_PROTECTION;
        if (task != NULL)
            scsi_free_scsi_task(task);
        if (!write_ok)
            return failed(ctx, "write-protection");
    }
    if (!read_exact(ctx, 1, written))
        return failed(ctx, "readback");
    if (held) {
        const char *ready_path = peer ? "/run/phantowd-lio/peer-ready" : "/run/phantowd-lio/primary-ready";
        const char *release_path = peer ? "/run/phantowd-lio/peer-release" : "/run/phantowd-lio/primary-release";
        FILE *ready = fopen(ready_path, "wx");
        int attempt;
        if (ready == NULL || fclose(ready) != 0)
            return failed(ctx, "peer-ready");
        for (attempt = 0; attempt < 30; attempt++) {
            if (access(release_path, F_OK) == 0)
                break;
            sleep(1);
        }
        if (attempt == 30 || !read_exact(ctx, 1, written))
            return failed(ctx, "peer-lifetime");
    }
    if (!strcmp(mode, "hold")) {
        FILE *ready;
        int attempt, idle_verified = 0;
        ready = fopen("/run/phantowd-lio/session-ready", "wx");
        if (ready == NULL || fclose(ready) != 0)
            return failed(ctx, "session-ready");
        /* The guest controller revokes this already-qualified session. */
        for (attempt = 0; attempt < 30; attempt++) {
            if (!idle_verified && access("/run/phantowd-lio/idle-check", F_OK) == 0) {
                if (!read_exact(ctx, 1, written))
                    return failed(ctx, "idle-session-io");
                ready = fopen("/run/phantowd-lio/idle-verified", "wx");
                if (ready == NULL || fclose(ready) != 0)
                    return failed(ctx, "idle-session-witness");
                idle_verified = 1;
            }
            if (access("/run/phantowd-lio/revoke", F_OK) == 0)
                break;
            sleep(1);
        }
        if (attempt == 30)
            return failed(ctx, "session-budget");
        task = iscsi_read16_sync(ctx, 0, 1, BLOCK, BLOCK, 0, 0, 0, 0, 0);
        write_ok = task != NULL && task->status == SCSI_STATUS_GOOD;
        if (task != NULL)
            scsi_free_scsi_task(task);
        if (write_ok)
            return failed(ctx, "session-not-revoked");
        if (iscsi_destroy_context(ctx) != 0)
            return failed(NULL, "revocation-close");
        puts("PHANTOWD_LIO_CLIENT_READY case=revoked");
        return 0;
    }
logout:
    if (iscsi_logout_sync(ctx) != 0 || iscsi_disconnect(ctx) != 0)
        return failed(ctx, "logout");
    if (iscsi_destroy_context(ctx) != 0)
        return failed(NULL, "close");
    printf("PHANTOWD_LIO_CLIENT_READY case=%s\n", mode);
    return 0;
}
