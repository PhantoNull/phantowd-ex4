// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

"use strict";

// An allowlisted browser report, not a device attestation or appliance backup.
// Never retain the source snapshot, serialize unknown fields, or perform I/O.
const PhantoWDSupportBundle = (() => {
  const record = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
  const integer = (value) => Number.isSafeInteger(value) && value >= 0;
  const unavailable = (value) => ({ status: value == null ? "unavailable" : "invalid" });
  const pick = (value, choices, fallback = "other") => choices.includes(value) ? value : fallback;
  const clock = (value) => Number.isSafeInteger(value) && value >= 0 && value <= 8640000000000000;
  const healthStates = ["healthy", "degraded", "syncing", "paused", "inactive", "unknown"];
  const identityStates = ["unavailable", "present", "invalid", "ambiguous", "unreadable"];
  const serviceNames = ["smb", "nfs", "iscsi"];
  const serviceStates = ["inactive", "starting", "admitted", "transitioning", "review_required", "stopped"];
  const serviceReviewReasons = ["storage_unverified", "cooling_unverified", "samba_journal_unresolved", "smb_nfs_paths_overlap"];
  const updateTrialStates = ["unavailable", "no_trial", "awaiting_confirmation", "candidate_confirmed",
    "fallback_confirmed", "review_required", "publication_interrupted", "candidate_boot_unrecorded",
    "candidate_confirmation_expired", "fallback_confirmation_historical"];
  const volumeMediaStates = ["space_available", "no_available_blocks", "no_free_inodes", "read_only"];
  const stateMediaStates = ["unavailable", ...volumeMediaStates];
  const maximumDataVolumes = 16;
  const coolingGateStates = ["verification_required", "qemu_research", "admission_lost"];
  const clockSynchronizationStates = ["kernel-synchronized", "kernel-unsynchronized", "leap-adjustment", "unavailable"];
  const certificateStates = ["valid", "expired", "not-yet-valid"];
  const networkCountLimits = {
    interfaces: 64, addresses: 256, routes: 512, unresolved_routes: 512,
    rules: 256, unresolved_rules: 256, next_hop_objects: 128, unresolved_next_hop_objects: 128,
  };
  const histogram = (keys) => Object.fromEntries(keys.map((key) => [key, 0]));

  function socTemperature(millicelsius, status) {
    const validValue = Number.isInteger(millicelsius) &&
      millicelsius >= -2147483648 && millicelsius <= 2147483647;
    switch (status) {
      case "observed":
        if (validValue) return { status, millicelsius };
        return { status: millicelsius == null ? "unavailable" : "invalid-reading" };
      case "not-applicable":
      case "unavailable":
      case "invalid-reading":
      case "ambiguous-zone":
        return { status };
      case undefined:
        return validValue ? { status: "legacy-observation", millicelsius } : null;
      default:
        return null;
    }
  }

  function certificateDate(value) {
    if (typeof value !== "string" || value.length !== 20 || !value.endsWith("Z")) return false;
    const parsed = new Date(value);
    return Number.isFinite(parsed.valueOf()) && parsed.toISOString() === `${value.slice(0, -1)}.000Z`;
  }

  function tlsCertificate(value) {
    if (!record(value) || !certificateStates.includes(value.status) ||
        !certificateDate(value.not_before) || !certificateDate(value.not_after) || value.not_before > value.not_after) return null;
    return { status: value.status, not_before: value.not_before, not_after: value.not_after };
  }

  function system(value) {
    if (!record(value) || value.schema_version !== 1 || !record(value.memory) ||
        !integer(value.memory.total_bytes) || value.memory.total_bytes === 0 ||
        !integer(value.memory.available_bytes) || value.memory.available_bytes > value.memory.total_bytes ||
        !Number.isFinite(value.uptime_seconds) || value.uptime_seconds < 0 || value.uptime_seconds > Number.MAX_SAFE_INTEGER ||
        typeof value.flashable !== "boolean" || typeof value.hardware_validated !== "boolean") return unavailable(value);
    // A numeric base only: local build labels can contain private names.
    const kernel = typeof value.kernel === "string" && value.kernel.length <= 128 ?
      value.kernel.match(/^([0-9]{1,2}\.[0-9]{1,3}(?:\.[0-9]{1,3})?)(?:[-+_][A-Za-z0-9._+-]{1,110})?$/)?.[1] : null;
    const temperature = socTemperature(value.soc_temperature_millicelsius, value.soc_temperature_status);
    return {
      status: "available", target: pick(value.target, ["qemu-armv5", "ui-preview-fixture"]),
      architecture: pick(value.architecture, ["arm", "arm64", "amd64", "386"]),
      goarm: pick(value.goarm, ["5", "5,softfloat", "6", "7"], "unspecified"),
      kernel_base: kernel || "unknown", flashable: value.flashable,
      hardware_validated: value.hardware_validated, uptime_seconds: Math.floor(value.uptime_seconds),
      memory: { total_bytes: value.memory.total_bytes, available_bytes: value.memory.available_bytes },
      ...(temperature ? { soc_temperature: temperature } : {}),
      ...(Object.hasOwn(value, "clock_synchronization") ? {
        clock_synchronization: pick(value.clock_synchronization, clockSynchronizationStates, "unavailable"),
      } : {}),
      ...(Object.hasOwn(value, "tls_certificate") ? {
        tls_certificate_status: tlsCertificate(value.tls_certificate)?.status ?? "unavailable",
      } : {}),
    };
  }

  function storage(value) {
    if (!record(value) || value.schema_version !== 2 || value.scope !== "kernel-sysfs-only" ||
        value.inventory_read_only !== true || value.block_devices_opened !== false || value.content_read !== false ||
        value.mutations_performed !== false || value.stable_identity_available !== false ||
        !Array.isArray(value.observations) || value.observations.length > 32 || value.device_count !== value.observations.length) return unavailable(value);
    const summary = { status: "available", device_count: value.device_count, block_count: 0, partition_count: 0,
      read_only_count: 0, removable_count: 0, serial_status: histogram(identityStates), wwn_status: histogram(identityStates) };
    for (const item of value.observations) {
      if (!record(item) || !["block", "partition"].includes(item.kind) ||
          typeof item.read_only !== "boolean" || typeof item.removable !== "boolean") return unavailable(value);
      summary[item.kind === "block" ? "block_count" : "partition_count"]++;
      if (item.read_only) summary.read_only_count++;
      if (item.removable) summary.removable_count++;
      if (item.kind === "block") {
        if (!identityStates.includes(item.serial_status) || !identityStates.includes(item.wwn_status)) return unavailable(value);
        summary.serial_status[item.serial_status]++;
        summary.wwn_status[item.wwn_status]++;
      }
    }
    return summary;
  }

  function arrays(value) {
    if (!record(value) || value.schema_version !== 1 || value.read_only !== true ||
        value.block_devices_opened !== false || value.disk_content_read !== false || value.mutations_performed !== false ||
        !["available", "partial", "unavailable", "unsupported"].includes(value.status) ||
        !Array.isArray(value.arrays) || value.arrays.length > 16 || value.array_count !== value.arrays.length ||
        (["unavailable", "unsupported"].includes(value.status) && value.arrays.length !== 0)) return unavailable(value);
    const summary = { status: value.status, observed_array_count: value.array_count, health: histogram(healthStates) };
    for (const item of value.arrays) {
      if (!record(item) || !healthStates.includes(item.health)) return unavailable(value);
      summary.health[item.health]++;
    }
    return summary;
  }

  function mounts(value) {
    if (!record(value) || value.schema_version !== 1 || value.scope !== "current-process-mount-namespace" ||
        value.read_only !== true || value.filesystem_contents_read !== false || value.mount_operations_performed !== false ||
        !Array.isArray(value.mounts) || value.mounts.length > 128 || value.mount_count !== value.mounts.length) return unavailable(value);
    const filesystemTypes = ["ext2", "ext3", "ext4", "xfs", "btrfs", "vfat", "tmpfs", "devtmpfs", "proc", "sysfs", "squashfs", "ubifs", "nfs", "nfs4", "cifs", "overlay", "other"];
    const summary = { status: "available", observed_mount_count: value.mount_count, read_only_count: 0, filesystems: histogram(filesystemTypes) };
    for (const item of value.mounts) {
      if (!record(item) || typeof item.read_only !== "boolean" || typeof item.filesystem !== "string") return unavailable(value);
      if (item.read_only) summary.read_only_count++;
      summary.filesystems[pick(item.filesystem, filesystemTypes)]++;
    }
    return summary;
  }

  function uint64Decimal(value) {
    return typeof value === "string" && /^(?:0|[1-9][0-9]{0,19})$/.test(value) &&
      (value.length < 20 || value <= "18446744073709551615");
  }

  function stateMediaUsage(value, state) {
    if (!record(value) || Object.keys(value).length !== 2 ||
        !Object.hasOwn(value, "available_bytes") || !Object.hasOwn(value, "free_inodes") ||
        !uint64Decimal(value.available_bytes) || !uint64Decimal(value.free_inodes)) return null;
    const bytes = value.available_bytes !== "0";
    const inodes = value.free_inodes !== "0";
    if (!(state === "space_available" && bytes && inodes ||
          state === "no_available_blocks" && !bytes && inodes ||
          state === "no_free_inodes" && !inodes || state === "read_only")) return null;
    return Object.freeze({ available_bytes: value.available_bytes, free_inodes: value.free_inodes });
  }

  function runtimeObservation(value, receivedAt) {
    if (!record(value) || !clock(receivedAt) || value.schema_version !== 1 || value.scope !== "supervisor-lifecycle") return null;
    const hasReasons = Object.hasOwn(value, "review_reasons");
    const hasTrial = Object.hasOwn(value, "update_trial");
    const hasMedia = Object.hasOwn(value, "state_media");
    const hasUsage = Object.hasOwn(value, "state_media_usage");
    const hasCooling = Object.hasOwn(value, "cooling_gate");
    const services = value.services;
    const reasons = hasReasons ? value.review_reasons : {};
    const usage = hasUsage ? stateMediaUsage(value.state_media_usage, value.state_media) : null;
    if (Object.keys(value).length !== 3 + Number(hasReasons) + Number(hasTrial) + Number(hasMedia) +
        Number(hasUsage) + Number(hasCooling) ||
        !record(services) || Object.keys(services).length !== serviceNames.length ||
        serviceNames.some((name) => !Object.hasOwn(services, name) || !serviceStates.includes(services[name])) ||
        !record(reasons) || Object.entries(reasons).some(([name, reason]) =>
          !serviceNames.includes(name) || services[name] !== "review_required" || !serviceReviewReasons.includes(reason)) ||
        (hasTrial && !updateTrialStates.includes(value.update_trial)) ||
        (hasMedia && !stateMediaStates.includes(value.state_media)) ||
        (hasUsage && (!hasMedia || !usage)) ||
        (hasCooling && !coolingGateStates.includes(value.cooling_gate))) return null;
    return Object.freeze({ receivedAt, value: Object.freeze({
      schema_version: 1, scope: "supervisor-lifecycle",
      services: Object.freeze(Object.fromEntries(serviceNames.map((name) => [name, services[name]]))),
      ...(hasReasons ? { review_reasons: Object.freeze({ ...reasons }) } : {}),
      ...(hasTrial ? { update_trial: value.update_trial } : {}),
      ...(hasMedia ? { state_media: value.state_media } : {}),
      ...(usage ? { state_media_usage: usage } : {}),
      ...(hasCooling ? { cooling_gate: value.cooling_gate } : {}),
    }) });
  }

  function volumeCapacityObservation(value, receivedAt) {
    if (!clock(receivedAt) || !record(value) || Object.keys(value).length !== 3 || value.schema_version !== 1 ||
        value.scope !== "admitted-data-volumes" || !Array.isArray(value.volumes) || value.volumes.length > maximumDataVolumes) return null;
    const volumes = [];
    const counts = histogram(volumeMediaStates);
    let previous = "";
    for (const row of value.volumes) {
      if (!record(row) || typeof row.volume_id !== "string" ||
          !/^[a-z][a-z0-9-]{0,63}$/.test(row.volume_id) || row.volume_id <= previous) return null;
      const hasSize = Object.hasOwn(row, "total_bytes") || Object.hasOwn(row, "used_bytes");
      if (Object.keys(row).length !== (hasSize ? 6 : 4)) return null;
      const usage = stateMediaUsage({ available_bytes: row.available_bytes, free_inodes: row.free_inodes }, row.state);
      if (!usage) return null;
      const volume = { volume_id: row.volume_id, state: row.state, usage };
      if (hasSize) {
        if (!uint64Decimal(row.total_bytes) || !uint64Decimal(row.used_bytes) || row.total_bytes === "0" ||
            BigInt(row.used_bytes) + BigInt(usage.available_bytes) > BigInt(row.total_bytes)) return null;
        volume.size = { total_bytes: row.total_bytes, used_bytes: row.used_bytes };
      }
      volumes.push(volume);
      counts[row.state]++;
      previous = row.volume_id;
    }
    return { volumes, summary: Object.freeze({ receivedAt, counts: Object.freeze(counts) }) };
  }

  function volumeCapacityReport(summary) {
    if (!record(summary) || !clock(summary.receivedAt) || !record(summary.counts) ||
        Object.keys(summary.counts).length !== volumeMediaStates.length) return null;
    const counts = Object.fromEntries(volumeMediaStates.map((state) => [state, summary.counts[state]]));
    const values = Object.values(counts);
    if (values.some((count) => !integer(count) || count > maximumDataVolumes) ||
        values.reduce((total, count) => total + count, 0) > maximumDataVolumes) return null;
    return { counts, received_at: new Date(summary.receivedAt).toISOString() };
  }

  function networkObservation(value, receivedAt) {
    if (!record(value) || !clock(receivedAt) || value.schema_version !== 1 ||
        value.scope !== "local-kernel-network" || Object.keys(value).length !== 3 ||
        !["schema_version", "scope", "counts"].every((key) => Object.hasOwn(value, key)) ||
        !record(value.counts)) return null;
    const counts = value.counts;
    const fields = Object.entries(networkCountLimits);
    if (Object.keys(counts).length !== fields.length ||
        fields.some(([name, maximum]) => !Object.hasOwn(counts, name) || !integer(counts[name]) || counts[name] > maximum) ||
        counts.unresolved_routes > counts.routes || counts.unresolved_rules > counts.rules ||
        counts.unresolved_next_hop_objects > counts.next_hop_objects) return null;
    return Object.freeze({ receivedAt, value: Object.freeze({
      schema_version: 1, scope: "local-kernel-network",
      counts: Object.freeze(Object.fromEntries(fields.map(([name]) => [name, counts[name]]))),
    }) });
  }

  function create(loaded, receivedAt) {
    if (!record(loaded) || !clock(receivedAt)) throw new Error("invalid support snapshot");
    // Only these new primitive-valued projections survive in the closure.
    const observations = { system: system(loaded.system), storage: storage(loaded.storage), arrays: arrays(loaded.arrays), mounts: mounts(loaded.mounts) };
    loaded = null;
    return Object.freeze({ serialize(now, supervisor, network, volumeCapacity) {
      if (!clock(now)) throw new Error("invalid support export clock");
      const reportObservations = { ...observations };
      const runtime = record(supervisor) ? runtimeObservation(supervisor.value, supervisor.receivedAt) : null;
      if (runtime) {
        const { services, review_reasons, update_trial, state_media, state_media_usage, cooling_gate } = runtime.value;
        const received_at = new Date(runtime.receivedAt).toISOString();
        reportObservations.service_runtime = { services, ...(review_reasons ? { review_reasons } : {}), received_at };
        if (update_trial !== undefined) reportObservations.update_trial = { status: update_trial, received_at };
        if (state_media !== undefined) reportObservations.state_media = { status: state_media, ...state_media_usage, received_at };
        if (cooling_gate !== undefined) reportObservations.cooling_gate = { status: cooling_gate, received_at };
      }
      const localNetwork = record(network) ? networkObservation(network.value, network.receivedAt) : null;
      if (localNetwork) {
        reportObservations.network = {
          counts: localNetwork.value.counts, received_at: new Date(localNetwork.receivedAt).toISOString(),
        };
      }
      const volumes = volumeCapacityReport(volumeCapacity);
      if (volumes) reportObservations.data_volume_space = volumes;
      const text = JSON.stringify({
        format: "phantowd-sanitized-support", schema_version: 1,
        scope: "browser-loaded-read-only-snapshot", atomic_snapshot: false,
        received_at: new Date(receivedAt).toISOString(), exported_at: new Date(now).toISOString(),
        age_status: now < receivedAt ? "clock-regressed" : "elapsed-browser-clock",
        snapshot_age_seconds: now < receivedAt ? null : Math.floor((now - receivedAt) / 1000),
        observations: reportObservations,
        limitations: ["browser-created report, not trusted device attestation", "sections are separate observations, not an atomic snapshot",
          "no SMART, filesystem integrity, backup, effective-access or migration qualification", "export performs no new API request or device operation"],
      }, null, 2) + "\n";
      if (new TextEncoder().encode(text).byteLength > 4096) throw new Error("support report exceeds bound");
      return text;
    } });
  }

  return Object.freeze({ create, socTemperature, tlsCertificate, runtimeObservation, volumeCapacityObservation, networkObservation });
})();
