<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors -->

# Thermal assessment

The internal policy reduces a qualified snapshot to a cooling decision and
fixed issue flags. The profile states which temperature sources are required
and gives their calibrated ranges, warning thresholds and shutdown thresholds.
It also gives the operating fan RPM floor, the tachometer ceiling, the maximum
age of each reading and the maximum span across all usable acquisition windows.
The maximum span is positive and at most the age limit. The profile has no
defaults.

Each acquisition window bounds the earliest and latest possible sampling
times on the current boot's monotonic clock, including known timing uncertainty.
Age is measured from the earliest bound. The latest bound must have passed
before evaluation. The consistency check spans the earliest start and the
latest end among all usable readings, including a single long acquisition.
An unknown or invalid window makes that reading unavailable.

| Evidence | Startup | Operating |
| --- | --- | --- |
| Required observations are fresh, close enough in time and within normal limits | Ready | Ready |
| Fresh temperatures reach a warning threshold and the rest of the evidence is usable | Cooling required | Cooling required |
| Required evidence is missing, stale, from the future or outside its calibrated range | Hold | Shutdown required |
| The usable temperature, fan or controller observations are too far apart in time | Hold | Shutdown required |
| Fresh evidence shows a critical temperature, fan underspeed or a controller fault | Shutdown required | Shutdown required |

### Fan evidence

The default source is an independently calibrated RPM reading. A profile
with positive `FanPulsesPerRevolution` and `MaximumFanPulseSilence` requires
a continuous count of one polarity of equally spaced tachometer edges.
The silence limit must fit within the observation age limit. Mixing sources
or supplying one in place of the other makes the observation unavailable.

For a count of N pulses, the conservative speed interval accounts for unknown
rotor phase. The lower bound uses max(0, N − 1) pulses over the longest
possible interval. The upper bound uses N + 1 over the shortest. Comparisons
use full precision before any division. Even the upper bound must be below
the RPM floor to confirm underspeed from the count. A range that crosses a
limit cannot establish readiness.

A positive count also needs a last edge with both time bounds inside the
capture. With zero edges, silence starts at the beginning of the capture.
If the shortest observed silence exceeds the calibrated limit, the policy
reports underspeed even when the average looks healthy. An uncertain crossing
alone makes the evidence unavailable. Unobserved time after the capture
does not count as silence. The original acquisition start governs freshness
and the entire capture contributes to skew. An interrupted or untrusted
counter cannot establish either motion or a confirmed stop.

With individual edge windows the policy checks all observed gaps. The
supervisor retains the last edge and sequence boundary by value after
admission. Successive recordings must be contiguous. A pause spanning the
boundary contributes to the same silence check. An aggregate cannot replace
a recording in this operating session.
[Recording format](../../../../board/wd/ex4/THERMAL-QUALIFICATION.md#replay-recorded-gpio-events)

### Supervision

Readiness represents one snapshot. `Supervisor` owns a copy of the qualified
profile and serializes decisions. `Observe` evaluates the current phase.
`Admit` makes a new assessment and enters operating only when the result is
ready and every required reading stays fresh beyond the admission instant.
If the earliest reading expires at that instant, admission stays on hold
with `ObservationDeadlineExpired`. Once shutdown is required, the supervisor
retains the first shutdown decision and its issue flags for its lifetime, even
if later readings recover.
A regressed elapsed time holds startup or requests shutdown in operation.
During operation, the first warning starts the profile's required cooling
recovery duration. A complete normal assessment at or before the deadline
clears the warning if all its acquisition windows start after the warning.
A warning that persists at the deadline or a first
assessment after the deadline requires shutdown with `CoolingRecoveryExpired`.
During startup, a warning withholds admission until fresh evidence shows
normal conditions.

After admission, `AssessmentDeadline` returns the earlier of the oldest
accepted reading's freshness limit and the active warning's recovery
deadline. Schedule that check independently of the sensor reader. If an
assessment is available at the deadline, submit it first and then check the
deadline. Without a replacement, `CheckAssessmentDeadline` latches the
shutdown reason when either limit is reached, even if the reader is still
blocked. `ObservationDeadlineExpired` identifies an expired freshness limit.
`Observe` and `Admit` require every reading in a replacement assessment to
remain fresh beyond the instant of evaluation. An assessment that misses
the operating deadline also latches shutdown. This keeps runtime and offline
replay decisions consistent when timer delivery is late or absent. The runtime
owns timer delivery and dispatch of the resulting protection.

On Linux, `StartRestartGuard` commits an armed record for the running kernel
boot in a dedicated directory before admission. The startup owner supplies
the independently provisioned directory and keeps it for that boot. After an
interrupted process, `RecoverRestartDecision` requires shutdown even when the
owner died before it could record the cause. A complete fault record retains
the first decision's issue flags. Incomplete publication, invalid records,
missing evidence and a different boot all require shutdown and review.

The guard exposes the same deadline checks and can retain a timer-triggered
shutdown as the first fault. A new sensor result that arrives after the
deadline also latches shutdown, even if the timer callback has yet to run.
Dispatch protection from the result before calling
`RecordShutdown`. The write retains the reason for review and has no automatic
retry. The armed record covers interruption before this write. A restart
cannot initialize a second guard over existing evidence. The startup owner
still has to qualify directory placement, the trusted clock and provider,
actual actuator deadlines, and fresh startup on a later boot.

A provider must collect each reading from the admitted source using a
monotonic clock for the current boot. Unknown device identity, conflicting
observations, uncertain cache age or an unqualified conversion make that
observation unavailable. A profile can select from the SoC and two thermistor
channels after independent qualification. A credible hazard still requires
shutdown when evidence is missing or collected too far apart.

The package works on in-memory data. The EX4 measurements and RPM limits,
startup-safe fan behavior, controller failure handling, actuator deadlines,
shutdown and watchdog recovery require separate evidence before this policy
can participate in an appliance's thermal supervision. The
[board research record](../../../../board/wd/ex4/README.md) documents the
current observation boundary.
