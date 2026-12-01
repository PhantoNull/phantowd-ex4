<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors -->

# Thermal assessment

The internal policy reduces a qualified snapshot to a cooling decision and
fixed issue flags. The profile states which temperature sources are required
and gives their calibrated ranges, warning thresholds and shutdown thresholds.
It also gives the operating fan RPM floor, the tachometer ceiling, the maximum
age of each reading and the maximum time from the oldest usable reading to the
newest. The maximum spread is positive and at most the age limit. The profile
has no defaults.

| Evidence | Startup | Operating |
| --- | --- | --- |
| Required observations are fresh, close enough in time and within normal limits | Ready | Ready |
| Fresh temperatures reach a warning threshold and the rest of the evidence is usable | Cooling required | Cooling required |
| Required evidence is missing, stale, from the future or outside its calibrated range | Hold | Shutdown required |
| The usable temperature, fan or controller observations are too far apart in time | Hold | Shutdown required |
| Fresh evidence shows a critical temperature, fan underspeed or a controller fault | Shutdown required | Shutdown required |

Readiness represents one snapshot. A future supervisor must own and serialize
the profile, observations and phase. It must collect each reading from the
admitted source using a monotonic clock for the current boot. Unknown device
identity, conflicting observations or an unqualified conversion make that
observation unavailable. A profile can select from the SoC and two thermistor
channels after independent qualification. Decisions carry every applicable
issue class. A credible hazard still requires shutdown when evidence is
missing or collected too far apart.

The package works on in-memory data. The EX4 measurements and RPM limits,
startup-safe fan behavior, controller failure handling, actuator deadlines,
shutdown, restart and watchdog recovery require separate evidence before this
policy can participate in an appliance's thermal supervision. The
[board research record](../../../../board/wd/ex4/README.md) documents the
current observation boundary.
