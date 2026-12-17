// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { createContext, Script } from "node:vm";

const source = await readFile(new URL("../../src/phantowd-api/ui/support-bundle.js", import.meta.url), "utf8");
const context = createContext({ TextEncoder, Date });
new Script(source).runInContext(context);
const factory = new Script("PhantoWDSupportBundle").runInContext(context);
const received = Date.parse("2026-01-01T00:00:00Z");

export function supportFixture() {
  const privateValue = "PRIVATE-SENTINEL-42";
  return {
    system: { schema_version: 1, target: "qemu-armv5", architecture: "arm", goarm: "5", kernel: `6.18.55-${privateValue}`,
      flashable: false, hardware_validated: false, uptime_seconds: 100.5,
      memory: { total_bytes: 512 * 1024 ** 2, available_bytes: 128 * 1024 ** 2 }, effective_uid: 1234,
      hostname: privateValue, token: privateValue },
    storage: { schema_version: 2, scope: "kernel-sysfs-only", inventory_read_only: true,
      block_devices_opened: false, content_read: false, mutations_performed: false, stable_identity_available: false,
      device_count: 2, observations: [
        { name: privateValue, kind: "block", read_only: false, removable: true, serial_status: "ambiguous", wwn_status: "present", serial: privateValue, wwn: privateValue },
        { name: privateValue, kind: "partition", read_only: true, removable: false, parent_name: privateValue, uuid: privateValue },
      ], limitations: [privateValue] },
    arrays: { schema_version: 1, status: "partial", read_only: true, block_devices_opened: false,
      disk_content_read: false, mutations_performed: false, array_count: 2,
      arrays: [{ name: privateValue, health: "healthy", members: [{ name: privateValue }] }, { name: privateValue, health: "degraded", error: privateValue }], limitations: [privateValue] },
    mounts: { schema_version: 1, scope: "current-process-mount-namespace", read_only: true,
      filesystem_contents_read: false, mount_operations_performed: false, mount_count: 2,
      mounts: [{ mount_point: privateValue, filesystem: "ext4", read_only: false, options: privateValue },
        { mount_point: privateValue, filesystem: privateValue, read_only: true }], limitations: [privateValue] },
    configuration: { user: privateValue, address: "192.0.2.9", key: privateValue }, logs: [privateValue],
  };
}

const report = factory.create(supportFixture(), received);
const text = report.serialize(received + 12000);
const parsed = JSON.parse(text);
assert.equal(parsed.format, "phantowd-sanitized-support");
assert.equal(parsed.schema_version, 1);
assert.equal(parsed.atomic_snapshot, false);
assert.equal(parsed.snapshot_age_seconds, 12);
assert.equal(parsed.observations.system.kernel_base, "6.18.55");
assert.equal(parsed.observations.system.uptime_seconds, 100);
assert.equal(parsed.observations.system.clock_synchronization, undefined);
assert.equal(parsed.observations.system.tls_certificate_status, undefined);
assert.equal(parsed.observations.storage.block_count, 1);
assert.equal(parsed.observations.storage.partition_count, 1);
assert.equal(parsed.observations.storage.serial_status.ambiguous, 1);
assert.equal(parsed.observations.arrays.status, "partial");
assert.equal(parsed.observations.arrays.health.degraded, 1);
assert.equal(parsed.observations.mounts.filesystems.ext4, 1);
assert.equal(parsed.observations.mounts.filesystems.other, 1);
assert.ok(!text.includes("PRIVATE-SENTINEL") && !text.includes("192.0.2.9"));
for (const key of ["effective_uid", "hostname", "token", "serial", "wwn", "uuid", "name", "parent_name", "members", "mount_point", "options", "configuration", "logs"]) {
  assert.ok(!text.includes(`"${key}":`), `private field ${key} leaked`);
}
assert.ok(new TextEncoder().encode(text).byteLength <= 4096);

const certificateValidity = {
  status: "expired",
  not_before: "2025-01-03T08:00:00Z",
  not_after: "2025-02-11T08:00:00Z",
  subject: "PRIVATE-SENTINEL",
};
const withClockAndTLS = supportFixture();
withClockAndTLS.system.clock_synchronization = "kernel-unsynchronized";
withClockAndTLS.system.tls_certificate = { ...certificateValidity };
const clockAndTLSReport = factory.create(withClockAndTLS, received);
withClockAndTLS.system.clock_synchronization = "kernel-synchronized";
withClockAndTLS.system.tls_certificate.status = "valid";
const clockAndTLSText = clockAndTLSReport.serialize(received);
const clockAndTLSObservation = JSON.parse(clockAndTLSText).observations.system;
assert.equal(clockAndTLSObservation.clock_synchronization, "kernel-unsynchronized");
assert.equal(clockAndTLSObservation.tls_certificate_status, "expired");
assert.ok(!clockAndTLSText.includes("PRIVATE-SENTINEL") && !clockAndTLSText.includes(certificateValidity.not_after));
assert.ok(!clockAndTLSText.includes(certificateValidity.not_before));

for (const [clockStatus, certificate, expectedClock, expectedTLS] of [
  ["kernel-synchronized", { ...certificateValidity, status: "valid" }, "kernel-synchronized", "valid"],
  ["leap-adjustment", { ...certificateValidity, status: "not-yet-valid" }, "leap-adjustment", "not-yet-valid"],
  ["unavailable", null, "unavailable", "unavailable"],
  ["PRIVATE-SENTINEL", { ...certificateValidity, status: "PRIVATE-SENTINEL" }, "unavailable", "unavailable"],
  [{ private: "PRIVATE-SENTINEL" }, { ...certificateValidity, not_after: "2025-02-31T08:00:00Z" }, "unavailable", "unavailable"],
  ["kernel-synchronized", { ...certificateValidity, not_before: "2025-02-12T08:00:00Z" }, "kernel-synchronized", "unavailable"],
]) {
  const input = supportFixture();
  input.system.clock_synchronization = clockStatus;
  input.system.tls_certificate = certificate;
  const exported = factory.create(input, received).serialize(received);
  const observation = JSON.parse(exported).observations.system;
  assert.equal(observation.clock_synchronization, expectedClock);
  assert.equal(observation.tls_certificate_status, expectedTLS);
  assert.ok(!exported.includes("PRIVATE-SENTINEL"));
}

const trialTime = received + 3000;
const runtimeValue = { schema_version: 1, scope: "supervisor-lifecycle",
  services: { smb: "review_required", nfs: "review_required", iscsi: "stopped" },
  review_reasons: { smb: "cooling_unverified", nfs: "storage_unverified" } };
const runtimeTime = new Date(trialTime).toISOString();
for (const status of ["unavailable", "no_trial", "awaiting_confirmation", "candidate_confirmed", "fallback_confirmed",
  "review_required", "publication_interrupted", "candidate_boot_unrecorded",
  "candidate_confirmation_expired", "fallback_confirmation_historical"]) {
  const observation = factory.runtimeObservation({ ...runtimeValue, update_trial: status }, trialTime);
  assert.ok(Object.isFrozen(observation) && Object.isFrozen(observation.value.services) && Object.isFrozen(observation.value.review_reasons));
  const trialText = report.serialize(trialTime + 2000, { ...observation, binding: "PRIVATE-SENTINEL", raw: "PRIVATE-SENTINEL" });
  const observations = JSON.parse(trialText).observations;
  assert.deepEqual(observations.update_trial, { status, received_at: runtimeTime });
  assert.deepEqual(observations.service_runtime, { services: runtimeValue.services, review_reasons: runtimeValue.review_reasons, received_at: runtimeTime });
  assert.ok(!trialText.includes("PRIVATE-SENTINEL") && new TextEncoder().encode(trialText).byteLength <= 4096);
}
const runtimeInput = structuredClone(runtimeValue);
const retainedRuntime = factory.runtimeObservation(runtimeInput, trialTime);
runtimeInput.services.nfs = "inactive";
runtimeInput.review_reasons.smb = "PRIVATE-SENTINEL";
const exportedRuntime = JSON.parse(report.serialize(trialTime, retainedRuntime)).observations;
assert.deepEqual(exportedRuntime.service_runtime, { services: runtimeValue.services, review_reasons: runtimeValue.review_reasons, received_at: runtimeTime });
assert.equal(exportedRuntime.update_trial, undefined);
assert.equal(exportedRuntime.state_media, undefined);
for (const state of ["unavailable", "space_available", "no_available_blocks", "no_free_inodes", "read_only"]) {
  const observation = factory.runtimeObservation({ ...runtimeValue, state_media: state }, trialTime);
  const mediaText = report.serialize(trialTime, observation);
  assert.deepEqual(JSON.parse(mediaText).observations.state_media, { status: state, received_at: runtimeTime });
  assert.ok(new TextEncoder().encode(mediaText).byteLength <= 4096);
}
const capacityValue = { ...runtimeValue, state_media: "no_free_inodes",
  state_media_usage: { available_bytes: "18446744073709551615", free_inodes: "0" } };
const capacity = factory.runtimeObservation(capacityValue, trialTime);
assert.deepEqual(JSON.parse(report.serialize(trialTime, capacity)).observations.state_media,
  { status: "no_free_inodes", available_bytes: "18446744073709551615", free_inodes: "0", received_at: runtimeTime });
for (const invalid of [null, { ...runtimeValue, update_trial: "__proto__" },
  { ...runtimeValue, update_trial: { raw: "PRIVATE-SENTINEL" } },
  { ...runtimeValue, state_media: { status: "read_only", path: "PRIVATE-SENTINEL" } },
  { ...capacityValue, state_media: "unavailable" },
  { ...capacityValue, state_media_usage: { ...capacityValue.state_media_usage, free_inodes: "1" } },
  { ...capacityValue, state_media_usage: { ...capacityValue.state_media_usage, path: "PRIVATE-SENTINEL" } },
  { ...runtimeValue, boot_id: "PRIVATE-SENTINEL" },
  { ...runtimeValue, services: { ...runtimeValue.services, unknown: "inactive" } },
  { ...runtimeValue, review_reasons: { iscsi: "cooling_unverified" } },
  { ...runtimeValue, review_reasons: { smb: "PRIVATE-SENTINEL" } }]) {
  assert.equal(factory.runtimeObservation(invalid, trialTime), null);
  const observations = JSON.parse(report.serialize(trialTime, { value: invalid, receivedAt: trialTime })).observations;
  assert.equal(observations.service_runtime, undefined);
  assert.equal(observations.update_trial, undefined);
  assert.equal(observations.state_media, undefined);
}
assert.equal(factory.runtimeObservation(runtimeValue, "PRIVATE-SENTINEL"), null);
assert.equal(JSON.parse(report.serialize(trialTime)).observations.service_runtime, undefined,
  "the report must not retain an earlier exported supervisor observation");

const network = { schema_version: 1, scope: "local-kernel-network", counts: {
  interfaces: 64, addresses: 256, routes: 512, unresolved_routes: 512,
  rules: 256, unresolved_rules: 256, next_hop_objects: 128, unresolved_next_hop_objects: 128,
} };
const originalCounts = { ...network.counts };
const retainedNetwork = factory.networkObservation(network, trialTime);
network.counts.addresses = 3;
assert.ok(Object.isFrozen(retainedNetwork.value.counts));
const volumeStates = ["space_available", "no_available_blocks", "no_free_inodes", "read_only"];
const rawCapacity = { schema_version: 1, scope: "admitted-data-volumes", volumes:
  Array.from({ length: 16 }, (_, index) => {
    const state = volumeStates[index % volumeStates.length];
    return { volume_id: `private-storage-${String(index).padStart(2, "0")}`, state,
      available_bytes: state === "no_available_blocks" ? "0" : "1152921504606846976",
      free_inodes: state === "no_free_inodes" ? "0" : "17" };
  }),
};
const volumeSummary = factory.volumeCapacityObservation(rawCapacity, trialTime).summary;
assert.ok(Object.isFrozen(volumeSummary) && Object.isFrozen(volumeSummary.counts));
rawCapacity.volumes[0].state = "read_only";
const combined = clockAndTLSReport.serialize(trialTime, factory.runtimeObservation({ ...runtimeValue,
  update_trial: "fallback_confirmation_historical", state_media: "no_available_blocks", cooling_gate: "verification_required",
}, trialTime), retainedNetwork, volumeSummary);
const combinedObservations = JSON.parse(combined).observations;
assert.deepEqual(combinedObservations.network, { counts: originalCounts, received_at: runtimeTime });
assert.deepEqual(combinedObservations.data_volume_space,
  { counts: Object.fromEntries(volumeStates.map((state) => [state, 4])), received_at: runtimeTime });
assert.ok(!/private-storage|1152921504606846976/.test(combined));
assert.ok(new TextEncoder().encode(combined).byteLength <= 4096);
const emptyVolumes = factory.volumeCapacityObservation({ ...rawCapacity, volumes: [] }, trialTime).summary;
const exportedVolumes = (summary) => JSON.parse(report.serialize(trialTime, null, null, summary)).observations.data_volume_space;
assert.deepEqual(exportedVolumes(emptyVolumes),
  { counts: Object.fromEntries(volumeStates.map((state) => [state, 0])), received_at: runtimeTime });
assert.equal(exportedVolumes(), undefined);
for (const counts of [
  { ...volumeSummary.counts, read_only: 17 },
  { ...volumeSummary.counts, read_only: 5 },
  { ...volumeSummary.counts, read_only: "PRIVATE-SENTINEL" },
  { ...volumeSummary.counts, mount: "PRIVATE-SENTINEL" },
]) {
  assert.equal(exportedVolumes({ ...volumeSummary, counts }), undefined);
}
assert.equal(factory.volumeCapacityObservation(rawCapacity, "PRIVATE-SENTINEL"), null);
assert.equal(factory.volumeCapacityObservation({ ...rawCapacity, volumes: [...rawCapacity.volumes, rawCapacity.volumes[0]] }, trialTime), null);
const sizedVolume = { ...rawCapacity.volumes[0], total_bytes: "3458764513820540928", used_bytes: "1152921504606846976" };
const sized = (row) => factory.volumeCapacityObservation({ ...rawCapacity, volumes: [row] }, trialTime);
assert.deepEqual({ ...sized(sizedVolume).volumes[0].size },
  { total_bytes: sizedVolume.total_bytes, used_bytes: sizedVolume.used_bytes });
assert.equal(sized({ ...sizedVolume, used_bytes: "3458764513820540928" }), null);
assert.equal(sized({ ...sizedVolume, total_bytes: "0" }), null);
assert.equal(sized({ ...sizedVolume, used_bytes: undefined }), null);
assert.equal(sized({ ...sizedVolume, unrelated: "PRIVATE-SENTINEL" }), null);
const inheritedCounts = { ...originalCounts, substitute: 64 };
delete inheritedCounts.interfaces;
Object.setPrototypeOf(inheritedCounts, { interfaces: 64 });
for (const value of [
  { ...network, hostname: "PRIVATE-SENTINEL" },
  { ...network, counts: { ...originalCounts, address: "PRIVATE-SENTINEL" } },
  { ...network, counts: { ...originalCounts, interfaces: 65 } },
  { ...network, counts: { ...originalCounts, routes: 0 } },
  { ...network, counts: { ...originalCounts, addresses: "3" } },
  { ...network, counts: { ...originalCounts, addresses: -1 } },
  { ...network, counts: inheritedCounts },
]) {
  assert.equal(factory.networkObservation(value, trialTime), null);
  const output = report.serialize(trialTime, null, { value, receivedAt: trialTime });
  assert.equal(JSON.parse(output).observations.network, undefined);
  assert.ok(!output.includes("PRIVATE-SENTINEL"));
}
assert.equal(factory.networkObservation(network, "PRIVATE-SENTINEL"), null);
assert.equal(JSON.parse(report.serialize(trialTime)).observations.network, undefined);

const projectedTemperature = (input) => JSON.parse(factory.create(input, received).serialize(received))
  .observations.system.soc_temperature;
assert.equal(projectedTemperature(supportFixture()), undefined);
for (const [status, input, expected] of [
  ["observed", 0, { status: "observed", millicelsius: 0 }],
  ["observed", -500, { status: "observed", millicelsius: -500 }],
  ["observed", null, { status: "unavailable" }],
  ["observed", "47500", { status: "invalid-reading" }],
  ["observed", 2147483648, { status: "invalid-reading" }],
  ["observed", -2147483649, { status: "invalid-reading" }],
  ["observed", 51000.5, { status: "invalid-reading" }],
  ["unavailable", 47500, { status: "unavailable" }],
  ["invalid-reading", 47500, { status: "invalid-reading" }],
  ["ambiguous-zone", 47500, { status: "ambiguous-zone" }],
  ["not-applicable", 47500, { status: "not-applicable" }],
  ["__proto__", 47500, undefined],
  [{ private: "PRIVATE-SENTINEL" }, 47500, undefined],
  [undefined, 47500, { status: "legacy-observation", millicelsius: 47500 }],
  [undefined, "47500", undefined],
]) {
  const inputSystem = supportFixture();
  inputSystem.system.soc_temperature_status = status;
  inputSystem.system.soc_temperature_millicelsius = input;
  assert.deepEqual(projectedTemperature(inputSystem), expected);
}

// Factory projections have no references to mutable source objects.
const mutable = supportFixture();
const retained = factory.create(mutable, received);
mutable.system.memory.available_bytes = 0;
mutable.arrays.arrays[1].health = "healthy";
mutable.mounts.mounts[0].filesystem = "cifs";
mutable.system.toJSON = () => ({ secret: "PRIVATE-SENTINEL" });
assert.equal(retained.serialize(received + 12000), text);
const absent = JSON.parse(factory.create({}, received).serialize(received));
for (const domain of ["system", "storage", "arrays", "mounts"]) assert.equal(absent.observations[domain].status, "unavailable");
const backwards = JSON.parse(report.serialize(received - 1000));
assert.equal(backwards.age_status, "clock-regressed");
assert.equal(backwards.snapshot_age_seconds, null);
for (const badClock of [NaN, Infinity, -1, 0.5, 8640000000000001, "2026-01-01", null]) {
  assert.throws(() => factory.create({}, badClock));
  assert.throws(() => report.serialize(badClock));
}

const mutations = [
  ["system", (f) => { f.schema_version = 2; }],
  ["system", (f) => { f.memory.available_bytes = f.memory.total_bytes + 1; }],
  ["system", (f) => { f.memory.total_bytes = Number.MAX_SAFE_INTEGER + 1; }],
  ["system", (f) => { f.uptime_seconds = NaN; }],
  ["system", (f) => { f.flashable = "false"; }],
  ["storage", (f) => { f.schema_version = 1; }],
  ["storage", (f) => { f.device_count++; }],
  ["storage", (f) => { f.block_devices_opened = true; }],
  ["storage", (f) => { f.stable_identity_available = true; }],
  ["storage", (f) => { f.observations[0].kind = "__proto__"; }],
  ["storage", (f) => { f.observations[0].serial_status = "__proto__"; }],
  ["storage", (f) => { f.observations[0].read_only = null; }],
  ["arrays", (f) => { f.array_count++; }],
  ["arrays", (f) => { f.status = "__proto__"; }],
  ["arrays", (f) => { f.status = "unavailable"; }],
  ["arrays", (f) => { f.arrays[0].health = "__proto__"; }],
  ["arrays", (f) => { f.disk_content_read = true; }],
  ["mounts", (f) => { f.scope = "unknown"; }],
  ["mounts", (f) => { f.mount_count++; }],
  ["mounts", (f) => { f.mount_operations_performed = true; }],
  ["mounts", (f) => { f.mounts[0].read_only = 1; }],
];
for (const [domain, mutate] of mutations) {
  const input = supportFixture();
  mutate(input[domain]);
  const result = JSON.parse(factory.create(input, received).serialize(received));
  assert.deepEqual(result.observations[domain], { status: "invalid" }, `invalid ${domain} exported partial fields`);
  for (const other of ["system", "storage", "arrays", "mounts"].filter((key) => key !== domain)) {
    assert.ok(["available", "partial"].includes(result.observations[other].status), "invalid domain erased independent observations");
  }
}
for (const [domain, list, count, max] of [["storage", "observations", "device_count", 32], ["arrays", "arrays", "array_count", 16], ["mounts", "mounts", "mount_count", 128]]) {
  const input = supportFixture();
  input[domain][list] = Array.from({ length: max }, () => ({ ...input[domain][list][0] }));
  input[domain][count] = max;
  input[domain].ignored = "PRIVATE-SENTINEL".repeat(100000);
  const atLimit = factory.create(input, received).serialize(received);
  assert.ok(new TextEncoder().encode(atLimit).byteLength <= 4096 && !atLimit.includes("PRIVATE-SENTINEL"));
  input[domain][list].push({ ...input[domain][list][0] });
  input[domain][count]++;
  assert.deepEqual(JSON.parse(factory.create(input, received).serialize(received)).observations[domain], { status: "invalid" });
}
for (const status of ["unavailable", "unsupported"]) {
  const input = supportFixture();
  input.arrays.status = status;
  input.arrays.arrays = [];
  input.arrays.array_count = 0;
  assert.equal(JSON.parse(factory.create(input, received).serialize(received)).observations.arrays.status, status);
}
for (const kernel of ["192.0.2.9", "PRIVATE-SENTINEL", "6.18.55\nPRIVATE-SENTINEL", "6".repeat(129)]) {
  const input = supportFixture();
  input.system.kernel = kernel;
  assert.equal(JSON.parse(factory.create(input, received).serialize(received)).observations.system.kernel_base, "unknown");
}
process.stdout.write("Sanitized support report projection, privacy, bounds and clock controls passed.\n");
