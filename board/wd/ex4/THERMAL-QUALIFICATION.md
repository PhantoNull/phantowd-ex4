<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors -->

# EX4 cooling qualification

The existing Stage B3 image observes the Kirkwood SoC sensor during a bounded
diskless trial. That observation and the host policy tests are recorded in the
[hardware matrix](HARDWARE-QUALIFICATION.md#physical-capability-matrix).
Product qualification uses a dedicated EX4. The readings, RPM limits,
startup state and stop times still need measurement.
[G8](../../../ROADMAP.md#g8-qualifying-m10-while-preserving-the-only-ex4)

## RC0 console observation

From the RC0 root console run `/etc/init.d/S51phantowd-management cooling-status`
to record the current startup gate basis and SoC sensor status. The command
works before the management volume is published and reads the kernel sensor
each time. An absent, invalid or ambiguous sensor produces a status without
a number. A readable EX4 sensor reports signed millidegrees while the cooling
status remains `unverified`. The external timing, controller and fan
measurements below establish whether the registered readings are suitable for
workload admission and ongoing thermal protection.

For live service admission, read the authenticated dashboard's supervisor
status. It distinguishes a missing startup basis from the loss of previously
accepted cooling evidence during the same boot. The latter remains visible
after the observation returns. The root console command continues to report
the current platform observation, which can differ from the supervisor's
retained decision.

## Cooling loss during volume setup

The [NFS peer test](../../../support/qemu-nfs-peer.py) exercises a real
service bind in an isolated ARMv5 server guest. The fixture feeds synthetic
tachometer readings into the thermal supervisor. As soon as the kernel
reports the service target as a mount root, the fixture supplies a complete
second without pulses and cancels the caller. The test requires a latched
fan fault, removal of the temporary bind and clean reacquisition of the
registry writer. A subsequent healthy sample cannot restore admission to
the failed owner. A separate QEMU owner then runs the ordinary two-guest
NFS test, including remote writes and clean teardown.

This rehearsal leaves the original source mount in place. It tests rollback
of the service mount, without actuating a fan or powering down a board.

## Evidence per run

Bind each run to the board, controller and bootloader revisions, image
digest, external instrumentation and exact configuration. Record the fan
assembly, enclosure configuration, disposable disk population and workload.
Keep one capture timeline per boot, with the boot reference and the elapsed
time source. Align any external instrument clock to a common marker and record
the maximum alignment error. Capture the start and end of each reading and
include known timing uncertainty when deriving the earliest and latest possible
sampling times. The policy checks age from the earliest bound and the full
span across feeds. A completion timestamp alone does not establish freshness.
[Hardware record](HARDWARE-QUALIFICATION.md#record-a-qualification-result)

| Observation | Evidence to retain |
| --- | --- |
| Temperature | Channel, raw value and reported units, validity state, acquisition interval, reference reading, probe position and reference uncertainty. Record the signed SoC reading separately from each selected thermistor. |
| Fan | Controller report, independently observed shaft speed, acquisition interval and measurement method. Record pulses per revolution when deriving RPM from a tach signal. |
| Controller | Source of the health observation, receive time and validity. Capture initial behavior before software ownership, healthy updates and how an interrupted update becomes unavailable. |
| Protection | Times of the test stimulus, detected condition, decision, action and independently observed outcome. Retain the final power and storage state and the subsequent restart evidence. |

Keep start/end times for the oldest and newest accepted samples, with clock
uncertainty included. A repeated raw value may come from a fresh conversion
or a stale cache. Establish which occurred from the acquisition evidence and
leave ambiguous samples unavailable. Surface omitted, failed and interrupted
observations with the reason. Keep raw captures and unit identifiers private.

## Replay a captured boot timeline

Run the host replay tool from a private workspace after reviewing a capture.
From the repository, build it with the pinned Go toolchain.

```sh
cd src/phantowd-api
go build -mod=vendor -o "$REPLAY_BIN" ./cmd/ex4-cooling-replay
"$REPLAY_BIN" < "$REVIEWED_TRACE" > "$REPLAY_REPORT"
```

Use the `phantowd-ex4-cooling-trace-v1` format. Include the reviewed profile and
every assessment in order, using nanoseconds from the boot reference for
`at_ns`, `earliest_ns` and `latest_ns`. Profile durations also use
nanoseconds. Temperature values and limits use signed millidegrees Celsius,
and direct fan readings and speed limits use RPM. Omit an unavailable feed and retain the
reason with the capture. Use an `admit` step for an explicit workload admission
attempt and `observe` for other assessments. Record the expected action and
issue names for each step based on the trial plan.

For a reviewed pulse counter, set both `fan_pulses_per_revolution` and
`maximum_fan_pulse_silence_ns` in the profile. Supply `tachometer` in place
of `fan`. Record the count in `pulses` with bounds `start_earliest_ns`,
`start_latest_ns`, `end_earliest_ns` and `end_latest_ns`. When the count
is positive, include `last_pulse_earliest_ns` and `last_pulse_latest_ns`.
Omit both for zero pulses. Set `continuous` true only after verifying the
sampling interval, polarity, counter continuity and absence of lost edges,
wrap or reset. Preserve independent shaft observations and compare them
with the count over the same interval. A mode command, display value or
controller acknowledgment cannot establish rotation.

The [synthetic fan trace](../../../src/phantowd-api/cmd/ex4-cooling-replay/testdata/synthetic-fan.json)
starts near the floor, then admits a healthy sample. The next second has
30 pulses at two pulses per revolution, averaging 900 RPM. The last 200 ms
are silent, beyond the example limit of 100 ms. The supervisor requests
shutdown and retains that decision on a later healthy reading. All limits
are synthetic. This replay neither reads EX4 hardware nor drives the fan.
Verify a late stop, a complete stop, signal loss and the actual protection
response separately on dedicated hardware.

Use an `expire` step without observations to replay a missed operating
assessment. Enter the timer's actual dispatch time as `at_ns`. A timer
expiry requires a pending operating deadline and a dispatch at or after it.
The result records the deadline and supplied dispatch time under `expiry`
and names the expired freshness limit, cooling recovery limit or both.
Use `observe` to verify that an earlier shutdown stays latched. Preserve
the observed protection time separately.
An `observe` or `admit` step reveals a missed operating deadline even if
the trace omits the timer step. At the deadline a complete assessment can
renew admission only when every required reading stays fresh beyond that
instant. Initial admission also requires this freshness margin.

The tool runs the shared thermal supervisor. It returns 0 when all decisions
match, 1 when a decision differs and 2 when the trace cannot be read or
validated. Keep the report and its input SHA-256 with the private capture. The
report covers software decisions and sets `hardware_qualified` to `false`.
Record the observed fan, shutdown and subsequent restart separately. The
[example trace](../../../src/phantowd-api/cmd/ex4-cooling-replay/testdata/synthetic-warning.json)
uses synthetic timestamps and limits for software testing. Use measured values
and their uncertainty for an EX4 trial.

### Replay recorded GPIO events

For a single-line Linux GPIO v2 recording, add `gpio_line_offset` and
`gpio_timestamp_error_ns` to the calibrated pulse profile. Use the reviewed
controller-relative offset and a nonnegative bound on timestamp uncertainty
including interrupt latency. The [legacy input](LEGACY-HARDWARE-COMPATIBILITY.md#fan-tachometer-evidence)
is a candidate for comparison. No pin or calibration is selected by default.

Keep the capture timing bounds and `continuous` flag. Replace the aggregate
count and last-pulse fields with the following fields in each `tachometer`.

| Field | Required evidence |
| --- | --- |
| `start_seqno` | Sequence immediately before the gate, zero at the beginning of a new request. |
| `end_seqno` | Sequence at the end of the gate, independently retained before export. |
| `gpio_v2_events_base64` | Standard padded base64 of the original little-endian [Linux line event records](https://github.com/gregkh/linux/blob/v6.18.68/include/uapi/linux/gpio.h). Use an empty string only for verified zero events. |

Use a single rising-edge request on the same monotonic clock throughout.
Preserve the device identity, request configuration and raw records with the
private run. Both sequence fields in each 48-byte record must advance together.
The opening and closing sequence numbers must account for the complete
recording. Do not infer the closing sequence from a potentially truncated
file. A valid sequence alone cannot prove electrical continuity or exclude
events missed by the kernel. Mark incomplete acquisition as interrupted.

The supervisor checks the gaps before, between and after events. After
admission, adjacent captures must share an identical time boundary and
sequence number. The final edge carries forward so a pause split across
captures still counts. Missing records or timing ambiguities cannot establish
a healthy fan. A lost signal still requires independent diagnosis to
distinguish a stopped rotor from failed instrumentation. No device is opened
by the [replay decoder](../../../src/phantowd-api/cmd/ex4-cooling-replay/gpio.go).

### Previous replay results

At `6ccfa97b`, the host replay and its ARMv5 build agreed byte for byte on
32 assessments across ten synthetic three-channel traces. They also agreed on
the exit codes and diagnostics for an expected-decision mismatch and an
unknown temperature channel. The successful cases covered both sides of the
acquisition-span and fan-speed limits, missing and out-of-window observations,
critical readings on each channel, a controller fault, and retained shutdown
decisions. One trace checked that a late timer dispatch reports both expired
deadlines and records the intended deadline separately from the dispatch time.
The host was Linux amd64 and the ARMv5 executable ran under QEMU user-mode
ARM926 emulation. A separate system guest ran 28 policy and runtime tests
from `6ccfa97b` on the verified Linux 6.18.66 kernel from `5c6ffa42`. With a
disposable ext4 disk and networking disabled, it killed the supervision owner
before and after fault publication and verified the retained shutdown decision.
The guest also checked that the owner stays closed to workload admission when
an observation returns or cancellation follows a detected loss. Measurement
and protection trials remain part of the EX4 bench qualification.

## Exercise and review

| Stage | Required evidence |
| --- | --- |
| Cold and warm startup | Observe the initial fan speed independently, before the management service is ready. Capture controller readiness and later steady speed. Verify that incomplete evidence holds workload admission. |
| Stable idle and representative load | Measure the temperature of each intended channel and fan speed against the independent instruments. Record enclosure and ambient conditions, response lag and the steady readings. Include the intended disposable disk population before qualifying a loaded profile. |
| Loss or uncertainty | Exercise absent, stale, out-of-range and separated observations with controlled inputs first. Verify on the bench that the corresponding loss or fault is detected within the reviewed interval and that operating protection reaches its required outcome. |
| Temperature or fan hazard | Exercise warning, critical temperature, fan underspeed and controller failure through controlled stimuli. Establish fan response and verify the stop path through an independent observer. Keep the hardware's protective behavior available throughout the trial. |
| Interruption and restart | Verify the outcome when the supervisor or controller stops responding and after power on or restart. Verify that restarting the supervisor during the same boot preserves a pending shutdown. Require fresh evidence for the new boot before admitting work. Record any unsafe or uncertain outcome as an open qualification case. |

Derive the channel ranges, warning and shutdown levels, minimum and maximum
fan RPM, maximum observation age and maximum sample separation from the
measured results and their uncertainty. Measure and record the time allowed
to confirm cooling after an operating warning and verify that the runtime
assesses the system by that deadline. Record the reviewed stop deadline and
verify the outcome against it. Bind the accepted values and evidence to the
specific supported board, fan and controller combination. The policy can
evaluate that profile once the physical evidence and runtime ownership
are established. [In-memory policy](../../../src/phantowd-api/internal/thermalpolicy/README.md)
