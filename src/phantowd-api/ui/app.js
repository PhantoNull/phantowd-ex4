// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

"use strict";

const byId = (id) => document.getElementById(id);
const mib = (bytes) => `${(bytes / (1024 * 1024)).toFixed(0)} MiB`;
const gib = (bytes) => `${(bytes / (1024 ** 3)).toFixed(bytes >= 1024 ** 4 ? 1 : 0)} ${bytes >= 1024 ** 4 ? "TiB" : "GiB"}`;
const workspace = typeof PhantoWDWorkspace === "undefined" ? null : PhantoWDWorkspace;

function setText(id, value) {
  byId(id).textContent = String(value);
}

// Pending actions keep keyboard focus. Their handlers guard repeated activation.
function setButtonBusy(button, busy) {
  if (busy) {
    button.setAttribute("aria-disabled", "true");
    button.setAttribute("aria-busy", "true");
  } else {
    button.removeAttribute("aria-disabled");
    button.removeAttribute("aria-busy");
  }
}

function formatUptime(seconds) {
  if (!Number.isFinite(seconds) || seconds < 0) return "Uptime unavailable";
  const total = Math.floor(seconds);
  const days = Math.floor(total / 86400);
  const hours = Math.floor((total % 86400) / 3600);
  const minutes = Math.floor((total % 3600) / 60);
  return `${days}d ${hours}h ${minutes}m uptime`;
}

function formatObservedTime(value) {
  const date = new Date(value);
  if (Number.isNaN(date.valueOf())) return null;
  return new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "medium" }).format(date);
}

function setConnectionState(label, state = "ready") {
  setText("build-label", label);
  const indicator = byId("service-status-dot");
  indicator.classList.toggle("is-loading", state === "loading");
  indicator.classList.toggle("is-degraded", state === "degraded");
  indicator.classList.toggle("is-unavailable", state === "unavailable");
}

function validSystemObservation(system) {
  return system?.schema_version === 1 && system.memory !== null && typeof system.memory === "object" &&
    !Array.isArray(system.memory) && Number.isSafeInteger(system.memory.total_bytes) && system.memory.total_bytes > 0 &&
    Number.isSafeInteger(system.memory.available_bytes) && system.memory.available_bytes >= 0 &&
    system.memory.available_bytes <= system.memory.total_bytes &&
    Number.isFinite(system.uptime_seconds) && system.uptime_seconds >= 0 && system.uptime_seconds <= Number.MAX_SAFE_INTEGER &&
    typeof system.flashable === "boolean" && typeof system.hardware_validated === "boolean";
}

function renderSystem(system, { loadCurrentView = true } = {}) {
  if (!validSystemObservation(system)) throw new Error("System observation is invalid.");
  const buildLabel = system.target === "qemu-armv5" ? "Emulated NAS" :
    system.target === "ui-preview-fixture" ? "Demo NAS" : "Connected";
  setConnectionState(buildLabel);
  const profileNotice = system.target === "qemu-armv5" ? {
    title: "Emulator only.",
    copy: "This image is not flashable or validated on EX4 hardware. No production disks or NAND are accessed.",
    mark: "HARDWARE NOT VALIDATED",
  } : system.target === "ui-preview-fixture" ? {
    title: "Synthetic preview.",
    copy: "Every value in this view is generated fixture data. No device, disk, or emulator was examined.",
    mark: "FIXTURE DATA",
  } : {
    title: "Development image.",
    copy: "This target is not release-qualified. Values are observations only and do not authorize storage or firmware actions.",
    mark: "NOT RELEASE QUALIFIED",
  };
  setText("profile-notice-title", profileNotice.title);
  setText("profile-notice-copy", profileNotice.copy);
  setText("profile-notice-mark", profileNotice.mark);
  if (system.target === "ui-preview-fixture") {
    byId("logout").hidden = true;
    byId("logout-all").hidden = true;
    byId("password-panel").hidden = true;
  }
  setText("kernel-value", `Linux ${system.kernel}`);
  setText("runtime-value", `${system.architecture}${system.goarm ? ` · GOARM ${system.goarm}` : ""} · ${formatUptime(system.uptime_seconds)}`);
  setText("clock-sync-value", clockSynchronizationLabel(system.clock_synchronization));
  setTLSCertificate(system.tls_certificate);
  setSoCTemperature(system.soc_temperature_millicelsius, system.soc_temperature_status);
  setText("target-value", system.target || "Target unspecified");
  const total = Number(system.memory?.total_bytes) || 0;
  const available = Number(system.memory?.available_bytes) || 0;
  if (total > 0 && available <= total) {
    const used = total - available;
    const availablePercent = Math.max(0, Math.min(100, (available / total) * 100));
    setText("memory-value", `${mib(available)} available`);
    setText("memory-detail", `${mib(used)} in use of ${mib(total)}`);
    byId("memory-meter").style.width = `${availablePercent}%`;
    const meter = byId("memory-meter").parentElement;
    meter.setAttribute("aria-valuenow", String(Math.round(availablePercent)));
    meter.setAttribute("aria-label", `${Math.round(availablePercent)} percent memory available`);
  } else {
    setText("memory-value", "Unavailable");
    setText("memory-detail", "Memory values were missing or inconsistent");
    byId("memory-meter").style.width = "0";
    byId("memory-meter").parentElement.setAttribute("aria-valuenow", "0");
    byId("memory-meter").parentElement.setAttribute("aria-label", "Memory availability unavailable");
  }
  setText("firmware-value", system.mode || "Mode unspecified");
  setManagementExecutable(system.management_executable_sha256);
  const yesNoUnknown = (value) => value === true ? "yes" : value === false ? "no" : "unknown";
  setText("firmware-detail", `Flashable: ${yesNoUnknown(system.flashable)} · Hardware validated: ${yesNoUnknown(system.hardware_validated)}`);
  const observedAt = byId("observed-at");
  const formattedTime = formatObservedTime(system.observed_at);
  observedAt.textContent = formattedTime ? `Last observed ${formattedTime}` : "Observation time unavailable";
  if (formattedTime) observedAt.dateTime = new Date(system.observed_at).toISOString();
  else observedAt.removeAttribute("datetime");
  workspace?.systemObserved(system, loadCurrentView);
}

function setManagementExecutable(sha256) {
  const row = byId("management-executable-value");
  const valid = typeof sha256 === "string" && sha256.length === 64 && /^[0-9a-f]+$/.test(sha256);
  row.hidden = !valid;
  row.textContent = valid ? `Management executable SHA-256 ${sha256}` : "";
}

function clockSynchronizationLabel(status) {
  switch (status) {
    case "kernel-synchronized": return "Kernel clock reports synchronization";
    case "kernel-unsynchronized": return "Kernel clock is unsynchronized";
    case "leap-adjustment": return "Kernel clock reports a leap adjustment";
    default: return "Clock synchronization unavailable";
  }
}

function formatCertificateDate(value) {
  return `${value.replace("T", " ").slice(0, -1)} UTC`;
}

function setTLSCertificate(observation) {
  const row = byId("tls-certificate-value");
  if (observation === undefined) {
    row.textContent = "";
    row.hidden = true;
    return;
  }
  const certificate = PhantoWDSupportBundle.tlsCertificate(observation);
  let text = "HTTPS certificate validity unavailable";
  switch (certificate?.status) {
    case "valid":
      text = `HTTPS certificate expires ${formatCertificateDate(certificate.not_after)}`;
      break;
    case "expired":
      text = `HTTPS certificate expired ${formatCertificateDate(certificate.not_after)} per device clock`;
      break;
    case "not-yet-valid":
      text = `HTTPS certificate starts ${formatCertificateDate(certificate.not_before)} per device clock`;
      break;
  }
  row.textContent = text;
  row.hidden = false;
}

function setSoCTemperature(millidegrees, status) {
  const row = byId("soc-temperature-value");
  const observation = PhantoWDSupportBundle.socTemperature(millidegrees, status);
  let text = "";
  switch (observation?.status) {
    case "observed":
    case "legacy-observation":
      text = `SoC ${(observation.millicelsius / 1000).toFixed(1)} °C`;
      break;
    case "unavailable": text = "SoC temperature unavailable"; break;
    case "invalid-reading": text = "SoC temperature reading invalid"; break;
    case "ambiguous-zone": text = "SoC temperature sensor ambiguous"; break;
  }
  row.textContent = text;
  row.hidden = text === "";
}

function makeIdentityChip(label, status) {
  const chip = document.createElement("span");
  chip.className = `identity-chip ${["present", "invalid", "ambiguous", "unreadable"].includes(status) ? status : ""}`;
  chip.textContent = `${label} ${status || "unknown"}`;
  return chip;
}

function validStorageObservation(storage) {
  if (!(storage?.schema_version === 2 && storage.scope === "kernel-sysfs-only" &&
    storage.inventory_read_only === true && storage.block_devices_opened === false &&
    storage.content_read === false && storage.mutations_performed === false &&
    storage.stable_identity_available === false &&
    Array.isArray(storage.observations) && storage.observations.length <= 32 &&
    storage.device_count === storage.observations.length)) return false;
  const identities = ["unavailable", "present", "invalid", "ambiguous", "unreadable"];
  // Validate the bounded display envelope, not physical/stable identities or
  // authorization. Reject all rows before touching the DOM; missing metadata
  // never proves a complete empty inventory or current kernel read-only flag.
  for (const item of storage.observations) {
    if (item === null || typeof item !== "object" || Array.isArray(item) ||
        !["block", "partition"].includes(item.kind) ||
        typeof item.read_only !== "boolean" || typeof item.removable !== "boolean" ||
        (item.kind === "block" && (!identities.includes(item.serial_status) || !identities.includes(item.wwn_status)))) return false;
  }
  return true;
}

function renderStorage(storage) {
  if (!validStorageObservation(storage)) throw new Error("Storage observation is invalid.");
  const list = byId("device-list");
  list.replaceChildren();
  const observations = storage.observations;
  setText("device-count", `${observations.length} ${observations.length === 1 ? "device" : "devices"}`);
  if (observations.length === 0) {
    const empty = document.createElement("p");
    empty.className = "empty-state";
    empty.textContent = "No block devices are currently visible to this kernel.";
    list.append(empty);
    return;
  }
  for (const item of observations) {
    const row = document.createElement("article");
    row.className = "device-row";
    const name = document.createElement("div");
    name.className = "device-name";
    const glyph = document.createElement("span");
    glyph.className = "drive-glyph";
    glyph.setAttribute("aria-hidden", "true");
    glyph.textContent = "▤";
    const label = document.createElement("span");
    label.append(document.createTextNode(item.name || "unnamed"));
    const kind = document.createElement("small");
    kind.className = "device-kind";
    kind.textContent = `${item.kind || "block"} · ${item.major ?? "?"}:${item.minor ?? "?"}`;
    label.append(kind);
    name.append(glyph, label);

    const capacity = document.createElement("span");
    capacity.className = "device-capacity";
    capacity.textContent = Number.isFinite(Number(item.size_bytes)) ? gib(Number(item.size_bytes)) : "Unknown";

    const identities = document.createElement("div");
    identities.className = "identity-list";
    if (item.kind === "partition") {
      identities.append(makeIdentityChip("partition", `#${item.partition_number ?? "?"}`));
    } else {
      identities.append(makeIdentityChip("serial", item.serial_status), makeIdentityChip("WWN", item.wwn_status));
    }

    const access = document.createElement("span");
    access.className = `access-label${item.read_only ? " read-only" : ""}`;
    access.textContent = item.read_only ? "Kernel read-only" : "Observed only";
    row.append(name, capacity, identities, access);
    list.append(row);
  }
}

function validArrayObservation(inventory) {
  if (inventory?.schema_version !== 1 || inventory.read_only !== true ||
      inventory.block_devices_opened !== false || inventory.disk_content_read !== false ||
      inventory.mutations_performed !== false ||
      !["available", "partial", "unavailable", "unsupported"].includes(inventory.status) ||
      !Array.isArray(inventory.arrays) || inventory.arrays.length > 16 || inventory.array_count !== inventory.arrays.length ||
      (["unavailable", "unsupported"].includes(inventory.status) && inventory.arrays.length !== 0)) return false;
  for (const item of inventory.arrays) {
    if (item === null || typeof item !== "object" || Array.isArray(item) ||
        !["healthy", "degraded", "syncing", "paused", "inactive", "unknown"].includes(item.health) ||
        (Array.isArray(item.members) && (item.members.length > 32 ||
          item.members.some((member) => member === null || typeof member !== "object" || Array.isArray(member))))) return false;
  }
  return true;
}

const arraySyncLabels = new Map([
  ["recover", "Rebuilding"], ["resync", "Resyncing"], ["reshape", "Reshaping"],
  ["check", "Checking"], ["repair", "Repairing"], ["frozen", "Paused"],
]);

function renderArrays(inventory) {
  if (!validArrayObservation(inventory)) throw new Error("RAID observation is invalid.");
  workspace?.arrayStatus(inventory);
  const list = byId("array-list");
  list.replaceChildren();
  const arrays = inventory.arrays;
  const status = inventory.status || "unavailable";
  const count = Number(inventory.array_count);
  const visibleCount = Number.isInteger(count) ? count : arrays.length;
  setText("array-count", status === "available" ?
    `${visibleCount} ${visibleCount === 1 ? "array" : "arrays"}` :
    `RAID ${status}`);

  if (arrays.length === 0) {
    const empty = document.createElement("p");
    empty.className = "empty-state";
    empty.textContent = status === "available" ? "No software RAID arrays are currently visible to this kernel." :
      status === "unsupported" ? "This kernel does not expose RAID status; health is unknown." :
        "RAID inventory is incomplete or unavailable. No health conclusion is shown.";
    list.append(empty);
    return;
  }

  for (const array of arrays) {
    const row = document.createElement("article");
    row.className = "array-row";
    const title = document.createElement("div");
    title.className = "array-title";
    const name = document.createElement("strong");
    name.textContent = array.name || "unnamed array";
    const level = document.createElement("small");
    level.textContent = array.level || "level unknown";
    title.append(name, level);

    const health = document.createElement("span");
    health.className = `array-health array-health-${["healthy", "degraded", "syncing", "paused", "inactive"].includes(array.health) ? array.health : "unknown"}`;
    health.textContent = array.health || "unknown";

    const deviceState = document.createElement("span");
    const expected = Number(array.expected_devices);
    const active = Number(array.active_devices);
    const degraded = Number(array.degraded_devices);
    deviceState.textContent = Number.isInteger(expected) && Number.isInteger(active) ?
      `${active} of ${expected} drives active${degraded > 0 ? ` · ${degraded} degraded` : ""}` : "Drive count unavailable";

    const members = document.createElement("details");
    members.className = "array-members";
    const names = Array.isArray(array.members) ? array.members.map((member) => member.name).filter(Boolean) : [];
    const memberTitle = document.createElement("summary");
    memberTitle.textContent = "Member devices";
    const memberNames = document.createElement("span");
    memberNames.textContent = names.length > 0 ? names.join(", ") : "Member list unavailable";
    members.append(memberTitle, memberNames);

    const sync = document.createElement("span");
    const progress = array.sync_progress_percent;
    const action = arraySyncLabels.get(array.sync_action) ?? array.sync_action;
    sync.textContent = array.sync_action && array.sync_action !== "idle" ?
      `${action}${Number.isFinite(progress) ? ` · ${progress.toFixed(1)}%` : " · progress unavailable"}` :
      "No sync in progress";
    row.append(title, health, deviceState, members, sync);
    list.append(row);
  }
}

function validMountObservation(inventory) {
  if (inventory?.schema_version !== 1 || inventory.scope !== "current-process-mount-namespace" ||
      inventory.read_only !== true || inventory.filesystem_contents_read !== false || inventory.mount_operations_performed !== false ||
      !Array.isArray(inventory.mounts) || inventory.mounts.length > 128 || inventory.mount_count !== inventory.mounts.length) return false;
  for (const item of inventory.mounts) {
    if (item === null || typeof item !== "object" || Array.isArray(item) ||
        typeof item.read_only !== "boolean" || typeof item.filesystem !== "string") return false;
  }
  return true;
}

function renderMounts(inventory) {
  if (!validMountObservation(inventory)) throw new Error("Mount observation is invalid.");
  const list = byId("mount-list");
  list.replaceChildren();
  const mounts = inventory.mounts;
  const count = Number(inventory.mount_count);
  const visibleCount = Number.isInteger(count) ? count : mounts.length;
  setText("mount-count", `${visibleCount} ${visibleCount === 1 ? "mount" : "mounts"}`);

  if (mounts.length === 0) {
    const empty = document.createElement("p");
    empty.className = "empty-state";
    empty.textContent = "No mount entries are currently visible in this process namespace.";
    list.append(empty);
    return;
  }

  for (const mount of mounts) {
    const row = document.createElement("article");
    row.className = "mount-row";
    const point = document.createElement("strong");
    point.className = "mount-point";
    point.textContent = mount.mount_point || "Mount point unavailable";
    const filesystem = document.createElement("span");
    filesystem.textContent = mount.filesystem || "Filesystem unknown";
    const device = document.createElement("span");
    const major = Number(mount.device_major);
    const minor = Number(mount.device_minor);
    device.textContent = Number.isInteger(major) && Number.isInteger(minor) ? `${major}:${minor}` : "Device ID unavailable";
    const access = document.createElement("span");
    access.className = `mount-access${mount.read_only ? " read-only" : ""}`;
    access.textContent = mount.read_only ? "Read-only mount flag" : "Read-write mount flag";
    row.append(point, filesystem, device, access);
    list.append(row);
  }
}

function clearSystemObservation() {
  setText("kernel-value", "Unavailable");
  setText("runtime-value", "No current system observation");
  setText("clock-sync-value", "Clock synchronization unavailable");
  setTLSCertificate();
  setSoCTemperature();
  setText("target-value", "Target unavailable");
  setText("memory-value", "Unavailable");
  setText("memory-detail", "No current memory sample");
  byId("memory-meter").style.width = "0";
  byId("memory-meter").parentElement.setAttribute("aria-valuenow", "0");
  byId("memory-meter").parentElement.setAttribute("aria-label", "Memory availability unavailable");
  setText("firmware-value", "Unavailable");
  setManagementExecutable();
  setText("firmware-detail", "Current hardware and flashability state unavailable");
  setText("observed-at", "No current system observation");
  byId("observed-at").removeAttribute("datetime");
  setText("profile-notice-title", "System profile unavailable.");
  setText("profile-notice-copy", "System metadata could not be refreshed. No previous system values are shown.");
  setText("profile-notice-mark", "NO CURRENT SYSTEM DATA");
}

function clearStorageObservation() {
  setText("device-count", "Storage unavailable");
  const empty = document.createElement("p");
  empty.className = "empty-state";
  empty.textContent = "Storage observation unavailable. No current device values are shown.";
  byId("device-list").replaceChildren(empty);
  clearGPTObservation("Storage is unavailable. No GPT observation is shown.");
}

let gptObservationBusy = false;
let gptObservationGeneration = 0;
let gptObservationController = null;

function clearGPTObservation(message = "Not run. The ordinary snapshot and page load never invoke this observation.") {
  gptObservationGeneration++;
  gptObservationController?.abort();
  gptObservationController = null;
  gptObservationBusy = false;
  const button = byId("gpt-observe");
  button.disabled = false;
  button.removeAttribute("aria-busy");
  setText("gpt-observation-status", message);
}

function validGPTObservationSummary(value) {
  if (!value || value.schema_version !== 1 || value.status !== "complete" ||
      value.scope !== "manual-gpt-metadata-read-only" ||
      !Number.isInteger(value.eligible_candidate_count) || value.eligible_candidate_count < 0 || value.eligible_candidate_count > 6 ||
      !Number.isInteger(value.gpt_disk_count) || value.gpt_disk_count < 0 || value.gpt_disk_count > value.eligible_candidate_count ||
      !Number.isInteger(value.partition_count) || value.partition_count < 0 || value.partition_count > 1536 ||
      !Number.isInteger(value.unsupported_or_non_gpt_count) || value.unsupported_or_non_gpt_count < 0 || value.unsupported_or_non_gpt_count > value.eligible_candidate_count - value.gpt_disk_count ||
      !Number.isInteger(value.ambiguous_disk_guid_count) || value.ambiguous_disk_guid_count < 0 || value.ambiguous_disk_guid_count > value.gpt_disk_count ||
      !Number.isInteger(value.ambiguous_partuuid_count) || value.ambiguous_partuuid_count < 0 || value.ambiguous_partuuid_count > value.partition_count ||
      !["empty-candidate-set", "no-gpt-candidates", "partial-gpt-candidates", "all-candidates-gpt"].includes(value.gpt_coverage) ||
      typeof value.identity_evidence_incomplete !== "boolean" || value.content_read !== false ||
      value.mount_performed !== false || value.assembly_performed !== false || value.import_performed !== false ||
      value.mutations_performed !== false || !Array.isArray(value.limitations) || value.limitations.length !== 5) return false;
  const keys = ["schema_version", "status", "scope", "eligible_candidate_count", "gpt_disk_count", "partition_count",
    "unsupported_or_non_gpt_count", "gpt_coverage", "ambiguous_disk_guid_count", "ambiguous_partuuid_count",
    "identity_evidence_incomplete", "content_read", "mount_performed", "assembly_performed", "import_performed",
    "mutations_performed", "limitations"].sort();
  return Object.keys(value).sort().join("\n") === keys.join("\n");
}

function renderGPTObservation(value) {
  if (!validGPTObservationSummary(value)) throw new Error("GPT observation response is invalid.");
  const coverage = value.gpt_coverage.replaceAll("-", " ");
  let message = `Complete observation: ${value.eligible_candidate_count} eligible candidates; ${value.gpt_disk_count} GPT disks; ${value.partition_count} GPT partitions; coverage ${coverage}; ${value.ambiguous_disk_guid_count} ambiguous disk GUIDs; ${value.ambiguous_partuuid_count} ambiguous PARTUUIDs.`;
  if (value.identity_evidence_incomplete) message += " Some independent device-identity evidence is incomplete.";
  setText("gpt-observation-status", message);
}

async function observeGPTMetadata() {
  if (gptObservationBusy) return;
  gptObservationBusy = true;
  const generation = ++gptObservationGeneration;
  const button = byId("gpt-observe");
  const status = byId("gpt-observation-status");
  button.disabled = true;
  button.setAttribute("aria-busy", "true");
  status.textContent = "Starting one explicit GPT-only metadata observation. This may take up to 45 seconds.";
  const controller = new AbortController();
  gptObservationController = controller;
  const timeout = setTimeout(() => controller.abort(), 55000);
  try {
    const sessionResponse = await fetch("/api/v1/auth/session", { method: "GET", credentials: "same-origin", cache: "no-store", headers: { Accept: "application/json" }, signal: controller.signal });
    if (sessionResponse.status === 401) {
      const failure = new Error("Session expired."); failure.status = 401; throw failure;
    }
    if (!sessionResponse.ok) throw new Error("Could not verify the administrator session.");
    const session = await sessionResponse.json();
    if (typeof session.csrf_token !== "string" || session.csrf_token.length !== 43) throw new Error("The session token is unavailable.");
    if (generation !== gptObservationGeneration) return;
    const response = await fetch("/api/v1/storage/gpt-observation", {
      method: "POST", credentials: "same-origin", cache: "no-store", signal: controller.signal,
      headers: { Accept: "application/json", "X-PhantoWD-CSRF": session.csrf_token },
    });
    if (generation !== gptObservationGeneration) return;
    if (!response.ok) {
      const message = response.status === 401 ? "Session expired. Sign in again." :
        response.status === 403 ? "Session security check failed. Reload and sign in again." :
          response.status === 503 ? "GPT observation unavailable or busy. No partial result is shown; a later attempt must be explicit." :
            "GPT observation failed. No partial result is shown.";
      const failure = new Error(message); failure.status = response.status; throw failure;
    }
    const observation = await response.json();
    if (generation === gptObservationGeneration) renderGPTObservation(observation);
  } catch (failure) {
    if (generation !== gptObservationGeneration) return;
    if (failure?.status === 401) {
      await recheckRefusedSession("Session expired. Sign in again.");
    } else {
      status.textContent = failure?.name === "AbortError" ? "GPT observation timed out. No partial result is shown; it was not retried." :
        failure instanceof Error ? failure.message : "GPT observation failed. No partial result is shown.";
    }
  } finally {
    clearTimeout(timeout);
    if (generation === gptObservationGeneration) {
      gptObservationBusy = false;
      gptObservationController = null;
      button.disabled = false;
      button.removeAttribute("aria-busy");
    }
  }
}

function clearArrayObservation() {
  workspace?.arrayStatus();
  setText("array-count", "RAID unavailable");
  const empty = document.createElement("p");
  empty.className = "empty-state";
  empty.textContent = "RAID observation unavailable. No current array health is shown.";
  byId("array-list").replaceChildren(empty);
}

function clearMountObservation() {
  setText("mount-count", "Mounts unavailable");
  const empty = document.createElement("p");
  empty.className = "empty-state";
  empty.textContent = "Mount observation unavailable. No current mount values are shown.";
  byId("mount-list").replaceChildren(empty);
}

const diagnosticBodyLimits = Object.freeze({
  "/api/v1/file-services/configuration": 1024 * 1024,
  "/api/v1/nas-services/configuration": 2 * 1024 * 1024,
  "/api/v1/nas-services/backup": 1024 * 1024,
  "/api/v1/nas-services/summary": 4096,
  "/api/v1/nas-services/runtime-status": 1024,
  "/api/v1/nas-services/volume-capacity": 5 * 1024,
  "/api/v1/nas-services/account-review": 64 * 1024,
  "/api/v1/nas-services/samba-session-counts": 16 * 1024,
  "/api/v1/network/observation": 1024,
  "/api/v1/auth/status": 16 * 1024,
  "/api/v1/system": 16 * 1024,
  "/api/v1/storage": 64 * 1024,
  "/api/v1/arrays": 512 * 1024,
  "/api/v1/mounts": 4 * 1024 * 1024,
});

function boundedDiagnosticStructure(text, maximumContainers = 1024) {
  let quoted = false, escaped = false, depth = 0, containers = 0;
  for (const char of text) {
    if (quoted) {
      if (escaped) escaped = false;
      else if (char === "\\") escaped = true;
      else if (char === '"') quoted = false;
    } else if (char === '"') quoted = true;
    else if (char === "{" || char === "[") {
      if (++depth > 16 || ++containers > maximumContainers) return false;
    } else if (char === "}" || char === "]") {
      if (--depth < 0) return false;
    }
  }
  return !quoted && depth === 0;
}

async function readBoundedJSON(response, limit, signal, maximumContainers = 1024, parse = JSON.parse) {
  const invalid = () => new Error("diagnostic body unavailable");
  const canceled = () => Object.assign(new Error("diagnostic read canceled"), { name: "AbortError" });
  let reader;
  try { reader = response.body.getReader(); } catch { throw invalid(); }
  let complete = false, rejectAbort;
  const aborted = signal ? new Promise((resolve, reject) => { rejectAbort = reject; }) : null;
  const abort = () => rejectAbort(canceled());
  if (signal) signal.addEventListener("abort", abort, { once: true });
  try {
    if (signal?.aborted) throw canceled();
    let bytes = new Uint8Array(Math.min(4096, limit)), total = 0, chunks = 0;
    for (;;) {
      if (signal?.aborted) throw canceled();
      const pending = reader.read();
      const part = signal ? await Promise.race([pending, aborted]) : await pending;
      if (signal?.aborted) throw canceled();
      if (part?.done === true) break;
      if (part?.done !== false || ++chunks > 16384 || !ArrayBuffer.isView(part.value) ||
          part.value.BYTES_PER_ELEMENT !== 1 || part.value.byteLength === 0 || part.value.byteLength > limit - total) throw invalid();
      const needed = total + part.value.byteLength;
      if (needed > bytes.length) {
        let capacity = bytes.length;
        while (capacity < needed) capacity = Math.min(limit, capacity * 2);
        const grown = new Uint8Array(capacity);
        grown.set(bytes.subarray(0, total));
        bytes = grown;
      }
      bytes.set(part.value, total);
      total = needed;
    }
    const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes.subarray(0, total));
    if (!boundedDiagnosticStructure(text, maximumContainers)) throw invalid();
    const value = parse(text);
    if (signal?.aborted) throw canceled();
    complete = true;
    return { value, bytes: bytes.subarray(0, total) };
  } catch {
    throw signal?.aborted ? canceled() : invalid();
  } finally {
    if (signal) signal.removeEventListener("abort", abort);
    if (!complete) {
      // Cleanup must not await an underlying cancellation that never settles.
      // This requests stream cancellation, not verified server/kernel teardown.
      try { Promise.resolve(reader.cancel()).catch(() => {}); } catch { /* refusal remains */ }
    }
    try { reader.releaseLock(); } catch { throw invalid(); }
  }
}

async function readDiagnosticJSON(response, limit, signal) {
  return (await readBoundedJSON(response, limit, signal)).value;
}

const nasPolicyMediaProblems = new Map([
  ["nas_configuration_read_only", "is read-only"],
  ["nas_configuration_no_free_inodes", "has no free inodes"],
  ["nas_configuration_no_available_blocks", "has no space outside the filesystem reserve"],
]);

async function nasPolicyProblemResponse(path, response, signal) {
  if (response.status !== 503 || !["/api/v1/nas-services/configuration", "/api/v1/nas-services/summary",
    "/api/v1/nas-services/backup", "/api/v1/nas-services/restore-preview", "/api/v1/file-services/configuration",
    "/api/v1/file-services/backup", "/api/v1/file-services/restore-preview", "/api/v1/nas-services/volume-capacity"].includes(path)) return "";
  try {
    const problem = await readDiagnosticJSON(response, 1024, signal);
    if (Object.keys(problem).length !== 1) return "";
    if (path === "/api/v1/nas-services/volume-capacity") {
      return problem.error === "volume_capacity_review_required" ? problem.error : "";
    }
    if (problem.error === "nas_configuration_reconciliation_required" ||
        (nasPolicyMediaProblems.has(problem.error) &&
         ["/api/v1/nas-services/configuration", "/api/v1/file-services/configuration"].includes(path))) return problem.error;
    return "";
  } catch (failure) {
    if (failure?.name === "AbortError") throw failure;
    return "";
  }
}

// Settle the dashboard request even if the transport or response body keeps
// waiting after cancellation. A late result remains handled by the read.
function untilRequestCanceled(signal, read) {
  return new Promise((resolve, reject) => {
    const canceled = () => {
      signal.removeEventListener("abort", canceled);
      const failure = new Error("Request canceled.");
      failure.name = "AbortError";
      reject(failure);
    };
    if (signal.aborted) { canceled(); return; }
    signal.addEventListener("abort", canceled, { once: true });
    read().then((value) => {
      signal.removeEventListener("abort", canceled);
      if (signal.aborted) canceled();
      else resolve(value);
    }, (failure) => {
      signal.removeEventListener("abort", canceled);
      reject(failure);
    });
  });
}

// RC0 accepts only one request at a time across the NAS authority and
// its file-service projection. Sequence GETs from this tab through the
// complete body read. Each caller keeps its original deadline. Mutations
// always go directly to the server and are never queued or retried.
let nasReadTail;
function dashboardRequest(path, method, signal, read) {
  if (method !== "GET" || !(path.startsWith("/api/v1/nas-services/") ||
      path === servicePath || path === "/api/v1/file-services/backup")) {
    return untilRequestCanceled(signal, read);
  }
  const previous = nasReadTail;
  const result = untilRequestCanceled(signal, async () => {
    if (previous) await previous;
    if (signal.aborted) throw Object.assign(new Error("Request canceled."), { name: "AbortError" });
    return read();
  });
  // An expired waiter settles immediately but cannot release its predecessor.
  const tail = Promise.allSettled([previous, result]).then(() => {
    if (nasReadTail === tail) nasReadTail = undefined;
  });
  nasReadTail = tail;
  return result;
}

async function fetchDocument(path, { signal } = {}) {
  const limit = diagnosticBodyLimits[path];
  if (!Number.isSafeInteger(limit)) throw new Error("diagnostic path unavailable");
  if (!signal) {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 10000);
    try { return await fetchDocument(path, { signal: controller.signal }); }
    finally { clearTimeout(timeout); }
  }
  return dashboardRequest(path, "GET", signal, async () => {
    const response = await fetch(path, { method: "GET", headers: { Accept: "application/json" }, cache: "no-store", credentials: "same-origin", signal });
    if (!response.ok) {
      const failure = new Error("diagnostics unavailable");
      failure.status = response.status;
      const problem = await nasPolicyProblemResponse(path, response, signal);
      failure.policyRecovery = problem === "nas_configuration_reconciliation_required";
      failure.capacityReview = problem === "volume_capacity_review_required";
      try { Promise.resolve(response.body?.cancel()).catch(() => {}); } catch { /* keep original HTTP refusal */ }
      throw failure;
    }
    return readBoundedJSON(response, limit, signal, ["/api/v1/nas-services/backup", "/api/v1/nas-services/configuration", servicePath].includes(path) ? 65536 : 1024);
  });
}

async function fetchJSON(path, options) {
  return (await fetchDocument(path, options)).value;
}

const networkCountLabels = {
  interfaces: "Interfaces", addresses: "Addresses", routes: "Routes", unresolved_routes: "Unresolved routes",
  rules: "Routing rules", unresolved_rules: "Unresolved rules",
  next_hop_objects: "Next hop objects", unresolved_next_hop_objects: "Unresolved next hops",
};
let networkObservationController = null;
let networkObservation = null;

function clearNetworkObservation() {
  networkObservationController?.abort();
  networkObservationController = null;
  networkObservation = null;
  byId("network-observe").disabled = false;
  byId("network-observation-counts").replaceChildren();
  byId("network-observation-counts").hidden = true;
  setText("network-observation-message", "Network counts have not been checked.");
}

async function observeNetwork() {
  if (networkObservationController || logoutBusy || passwordBusy || byId("dashboard-content").hidden) return;
  clearNetworkObservation();
  const controller = new AbortController();
  networkObservationController = controller;
  const current = () => networkObservationController === controller;
  const timeout = setTimeout(() => controller.abort(), 10000);
  byId("network-observe").disabled = true;
  setText("network-observation-message", "Checking the local kernel network counts…");
  try {
    const value = await fetchJSON("/api/v1/network/observation", { signal: controller.signal });
    if (!current()) return;
    const observation = PhantoWDSupportBundle.networkObservation(value, Date.now());
    if (!observation) throw new Error("invalid network observation");
    const rows = Object.entries(observation.value.counts).map(([name, count]) => {
      const row = document.createElement("li");
      row.textContent = `${networkCountLabels[name]}: ${count}`;
      return row;
    });
    const list = byId("network-observation-counts");
    list.replaceChildren(...rows);
    list.hidden = false;
    networkObservation = observation;
    setText("network-observation-message", "Local kernel network counts observed.");
  } catch (failure) {
    if (!current()) return;
    if (failure?.status === 401) {
      await recheckRefusedSession("Session expired. Sign in again to check network counts.");
    } else {
      setText("network-observation-message", "Network observation unavailable.");
    }
  } finally {
    clearTimeout(timeout);
    if (current()) {
      networkObservationController = null;
      byId("network-observe").disabled = false;
    }
  }
}

let networkTrial = null;
let networkTrialController = null;
const networkTrialPath = "/api/v1/network/trial";
const networkTrialConfirmationPath = `${networkTrialPath}/confirmation`;

function validNetworkTrial(offer) {
  const prefix = /^(?:[0-9]{1,3}\.){3}[0-9]{1,3}\/[0-9]{1,2}$/;
  return offer && typeof offer.slot === "string" && ["lan-1", "lan-2"].includes(offer.slot) &&
    typeof offer.previous === "string" && prefix.test(offer.previous) &&
    typeof offer.candidate === "string" && prefix.test(offer.candidate) && offer.previous !== offer.candidate &&
    typeof offer.candidate_sha256 === "string" && /^[a-f0-9]{64}$/.test(offer.candidate_sha256) &&
    Number.isInteger(offer.window_seconds) && offer.window_seconds >= 15 && offer.window_seconds <= 300 &&
    ["available", "pending", "candidate-observed", "confirmed", "restore-previous"].includes(offer.phase) &&
    (offer.remaining_seconds === undefined || (offer.phase === "candidate-observed" &&
      Number.isInteger(offer.remaining_seconds) && offer.remaining_seconds >= 0 && offer.remaining_seconds <= offer.window_seconds));
}

function showNetworkTrial(offer, message) {
  networkTrial = offer;
  const addresses = byId("network-trial-addresses");
  addresses.hidden = !offer;
  addresses.textContent = offer ? `${offer.slot} · Original ${offer.previous} · Candidate ${offer.candidate}` : "";
  byId("network-trial-start").hidden = offer?.phase !== "available";
  byId("network-trial-confirm").hidden = offer?.phase !== "candidate-observed";
  const remaining = offer?.remaining_seconds;
  let leaseStatus = "";
  if (remaining !== undefined) {
    leaseStatus = remaining === 0 ? " Less than one second remained at the last check." :
      ` ${remaining} whole second${remaining === 1 ? "" : "s"} remained at the last check.`;
  }
  const statuses = {
    available: `Start a ${offer?.window_seconds}-second trial. The original address stays available.`,
    pending: "Trial setup is incomplete. Check again before continuing.",
    "candidate-observed": `Use the configured HTTPS management name through the candidate address to confirm. An unconfirmed address expires.${leaseStatus}`,
    confirmed: "Confirmation is recorded. Check that the candidate address is reachable before relying on it.",
    "restore-previous": "The trial ended. The original address remains selected.",
  };
  setText("network-trial-message", message ?? statuses[offer?.phase] ?? "");
}

function clearNetworkTrial() {
  networkTrialController?.abort();
  networkTrialController = null;
  showNetworkTrial(null);
  setButtonBusy(byId("network-trial-load"), false);
}

async function manageNetworkTrial(action) {
  if (networkTrialController || logoutBusy || passwordBusy || byId("dashboard-content").hidden) return;
  const reviewed = networkTrial;
  const mutating = action !== "load";
  if (action === "start" && reviewed?.phase !== "available" ||
      action === "confirm" && reviewed?.phase !== "candidate-observed") return;
  const controller = new AbortController();
  networkTrialController = controller;
  const current = () => networkTrialController === controller;
  const timeout = setTimeout(() => controller.abort(), action === "start" ? 20000 : 10000);
  const loadButton = byId("network-trial-load");
  const focused = document.activeElement;
  if (focused === byId("network-trial-start") || focused === byId("network-trial-confirm")) {
    loadButton.focus({ preventScroll: true });
  }
  showNetworkTrial(null, "Checking the network trial…");
  setButtonBusy(loadButton, true);
  const request = (path, options = {}) => untilRequestCanceled(controller.signal, async () => {
    const response = await fetch(path, { headers: { Accept: "application/json" },
      credentials: "same-origin", cache: "no-store", signal: controller.signal, ...options });
    if (!response.ok) {
      const failure = new Error("network trial request refused");
      failure.status = response.status;
      if ((path === networkTrialPath && action === "start" && response.status === 409) ||
          ([networkTrialPath, networkTrialConfirmationPath].includes(path) && response.status === 503)) {
        try { failure.code = (await readDiagnosticJSON(response, 2048, controller.signal))?.error; }
        catch { /* retain status */ }
      } else {
        try { Promise.resolve(response.body?.cancel()).catch(() => {}); } catch { /* retain status */ }
      }
      throw failure;
    }
    return readDiagnosticJSON(response, 2048, controller.signal);
  });
  try {
    let offer;
    if (!mutating) {
      offer = await request(networkTrialPath);
    } else {
      const session = await request("/api/v1/auth/session");
      if (!current() || controller.signal.aborted) return;
      if (typeof session.csrf_token !== "string" || session.csrf_token.length !== 43) throw new Error("session unavailable");
      const path = action === "confirm" ? networkTrialConfirmationPath : networkTrialPath;
      clearNetworkObservation();
      const result = await request(path, { method: "POST",
        headers: { Accept: "application/json", "Content-Type": "application/json", "X-PhantoWD-CSRF": session.csrf_token },
        body: JSON.stringify({ candidate_sha256: reviewed.candidate_sha256 }) });
      offer = action === "confirm" && result?.confirmed === true ? { ...reviewed, phase: "confirmed", remaining_seconds: undefined } : result;
      if (offer?.candidate_sha256 !== reviewed.candidate_sha256 ||
          offer.phase !== (action === "start" ? "candidate-observed" : "confirmed")) throw new Error("unexpected trial result");
    }
    if (!current() || controller.signal.aborted) return;
    if (!validNetworkTrial(offer)) throw new Error("invalid network trial");
    showNetworkTrial(offer);
  } catch (failure) {
    if (!current()) return;
    if (failure?.status === 401) {
      await recheckRefusedSession("Session expired. Sign in again to review the network trial.");
    } else if (action === "start" && failure?.code === "network_trial_address_in_use") {
      showNetworkTrial(null, "The candidate address is already in use on this link. The original address is still selected.");
    } else if (action === "confirm" && failure?.code === "network_trial_reconciliation_required") {
      showNetworkTrial({ ...reviewed, phase: "confirmed", remaining_seconds: undefined },
        "Confirmation is recorded. The live address change could not be verified. Reconnect using the original address.");
    } else if (failure?.code === "network_trial_reconciliation_required") {
      showNetworkTrial(null, "The network trial needs review. Reconnect using the original address and check the trial again.");
    } else {
      showNetworkTrial(null, mutating ? "Trial outcome unavailable. Check the current trial before trying again." :
        "An approved address trial is unavailable.");
    }
  } finally {
    clearTimeout(timeout);
    if (current()) {
      networkTrialController = null;
      setButtonBusy(loadButton, false);
    }
  }
}

let snapshotGeneration = 0;
let snapshotController = null;
let supportSnapshot = null;

function clearSupportSnapshot() {
  supportSnapshot = null;
  byId("support-download").disabled = true;
  setText("support-status", "No current loaded snapshot to export. Refresh the snapshot first.");
}

function prepareSupportSnapshot(results) {
  clearSupportSnapshot();
  try {
    const loaded = Object.fromEntries(["system", "storage", "arrays", "mounts"].map((key, index) =>
      [key, results[index].status === "fulfilled" ? results[index].value : null]));
    supportSnapshot = PhantoWDSupportBundle.create(loaded, Date.now());
    byId("support-download").disabled = false;
    setText("support-status", "Report ready from this loaded snapshot, including unavailable or invalid sections. Export will not refresh device observations.");
  } catch {
    setText("support-status", "Could not prepare a sanitized report. No file was created.");
  }
}

function exportSupportSnapshot() {
  const button = byId("support-download");
  if (!supportSnapshot || button.disabled || snapshotController || logoutBusy || passwordBusy || byId("dashboard-content").hidden) return;
  button.disabled = true;
  let anchor, url;
  try {
    const text = supportSnapshot.serialize(Date.now(), runtimeStatusState.observation, networkObservation, volumeSpaceSummary);
    url = URL.createObjectURL(new Blob([text], { type: "application/json" }));
    anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = "phantowd-sanitized-support-v1.json";
    document.body.append(anchor);
    anchor.click();
    setText("support-status", "Sanitized report download requested. Review counts, times and runtime details before sharing; this is not a configuration or data backup.");
  } catch {
    setText("support-status", "Report download could not be completed. No automatic retry was made.");
  } finally {
    anchor?.remove();
    if (url) setTimeout(() => URL.revokeObjectURL(url), 0);
    button.disabled = !supportSnapshot || byId("dashboard-content").hidden;
  }
}

function clearDiagnosticSnapshot(message) {
  snapshotGeneration++;
  snapshotController?.abort();
  snapshotController = null;
  clearSupportSnapshot();
  clearServiceDiagnostics();
  clearSystemObservation();
  clearStorageObservation();
  clearArrayObservation();
  clearMountObservation();
  clearNetworkObservation();
  setButtonBusy(byId("refresh"), false);
  setText("refresh-label", "Refresh NAS status");
  setText("snapshot-status", message);
  byId("error-banner").hidden = true;
}

function clearSnapshot(message) {
  workspace?.clear();
  clearDiagnosticSnapshot(message);
  clearNetworkTrial();
}

async function refreshSnapshot({ recheckSession = true } = {}) {
  if (snapshotController || logoutBusy || passwordBusy || byId("dashboard-content").hidden) return;
  const generation = ++snapshotGeneration;
  const controller = new AbortController();
  snapshotController = controller;
  clearSupportSnapshot();
  clearServiceDiagnostics();
  clearNetworkObservation();
  const current = () => generation === snapshotGeneration;
  const timeout = setTimeout(() => controller.abort(), 10000);
  const button = byId("refresh");
  const error = byId("error-banner");
  const status = byId("snapshot-status");
  const label = byId("refresh-label");
  setButtonBusy(button, true);
  label.textContent = "Refreshing…";
  status.textContent = "Refreshing the read-only snapshot…";
  error.hidden = true;
  setConnectionState("Refreshing snapshot…", "loading");
  try {
    let sessionRecovery;
    const paths = ["/api/v1/system", "/api/v1/storage", "/api/v1/arrays", "/api/v1/mounts"];
    const results = await Promise.allSettled(paths.map((path) =>
      fetchJSON(path, { signal: controller.signal }).catch((failure) => {
        if (failure?.status === 401 && current()) {
          sessionRecovery = recheckRefusedSession("Your session expired. Sign in again to continue.", recheckSession);
        }
        throw failure;
      })));
    if (sessionRecovery) await sessionRecovery;
    if (!current()) return;
    const [systemResult, storageResult, arraysResult, mountsResult] = results;

    const systemCurrent = systemResult.status === "fulfilled" && validSystemObservation(systemResult.value);
    const storageCurrent = storageResult.status === "fulfilled" && validStorageObservation(storageResult.value);
    const arraysCurrent = arraysResult.status === "fulfilled" && validArrayObservation(arraysResult.value);
    const mountsCurrent = mountsResult.status === "fulfilled" && validMountObservation(mountsResult.value);
    if (systemCurrent) renderSystem(systemResult.value, { loadCurrentView: recheckSession });
    else {
      clearSystemObservation();
      workspace?.markUnavailable();
    }
    if (storageCurrent) renderStorage(storageResult.value);
    else clearStorageObservation();
    if (arraysCurrent) renderArrays(arraysResult.value);
    else clearArrayObservation();
    if (mountsCurrent) renderMounts(mountsResult.value);
    else clearMountObservation();
    const displayCurrent = [systemCurrent, storageCurrent, arraysCurrent, mountsCurrent];
    // Do not publish an available aggregate after the displayed domain was
    // rejected. A fixed empty record yields the report's existing "invalid"
    // state without retaining private rejected details; null stays unavailable.
    prepareSupportSnapshot(results.map((result, index) => result.status === "fulfilled" && result.value != null && !displayCurrent[index] ?
      { status: "fulfilled", value: {} } : result));
    if (workspace && systemCurrent && recheckSession) void loadServiceRuntimeStatus();
    if (systemCurrent && recheckSession) workspace?.readCapacity();

    if (systemCurrent && storageCurrent && arraysCurrent && mountsCurrent) {
      status.textContent = "Read-only system, storage, RAID, and mount observations updated.";
      return;
    }

    const failedDomains = [
      !systemCurrent && "system",
      !storageCurrent && "storage",
      !arraysCurrent && "RAID",
      !mountsCurrent && "mount",
    ].filter(Boolean);
    const currentDomains = [
      systemCurrent && "system",
      storageCurrent && "storage",
      arraysCurrent && "RAID",
      mountsCurrent && "mount",
    ].filter(Boolean);
    const failureSummary = `${failedDomains.join(", ")} observation${failedDomains.length === 1 ? "" : "s"} unavailable.`;
    const currentSummary = currentDomains.length > 0 ?
      `${currentDomains.join(", ")} observation${currentDomains.length === 1 ? " is" : "s are"} current.` :
      "No observations are current.";
    setConnectionState(failedDomains.length === 4 ? "API unavailable" : "Partial snapshot", failedDomains.length === 4 ? "unavailable" : "degraded");
    status.textContent = failedDomains.length === 4 ?
      "System, storage, RAID, and mount observations unavailable. Current values were cleared." :
      `${currentSummary} ${failureSummary} Failed values were cleared.`;
    error.textContent = failedDomains.length === 4 ?
      "System, storage, RAID, and mount observations are unavailable. No current values are shown." :
      `${currentSummary} ${failureSummary} No previous values are shown for the unavailable section.`;
    error.hidden = false;
  } catch {
    if (!current()) return;
    clearSupportSnapshot();
    clearSystemObservation();
    workspace?.markUnavailable();
    clearStorageObservation();
    clearArrayObservation();
    clearMountObservation();
    setConnectionState("API unavailable", "unavailable");
    status.textContent = "System, storage, RAID, and mount observations unavailable. Current values were cleared.";
    error.textContent = "System, storage, RAID, and mount observations are unavailable. No current values are shown.";
    error.hidden = false;
  } finally {
    clearTimeout(timeout);
    if (current()) {
      snapshotController = null;
      setButtonBusy(button, false);
      label.textContent = "Refresh NAS status";
    }
  }
}

function setAuthError(message) {
  const error = byId("auth-error");
  error.textContent = message;
  error.hidden = false;
}

function showAuthUnavailable(peerSessionChanged = false) {
  authViewGeneration++;
  const peer = peerSessionChanged === true;
  const moveFocus = ["dashboard-content", "logout", "auth-form"].some((id) => byId(id).contains(document.activeElement));
  clearSnapshot("Administrator session unavailable. No current diagnostic snapshot is shown.");
  clearGPTObservation("Administrator session unavailable. No GPT observation is shown.");
  clearPasswordFields();
  clearServicePolicy();
  clearSavedPolicy();
  clearPolicyDraft();
  clearISCSIPreview();
  byId("auth-panel").hidden = false;
  byId("dashboard-content").hidden = true;
  byId("logout").hidden = true;
  byId("auth-form").hidden = true;
  byId("auth-retry").hidden = false;
  byId("auth-password").value = "";
  setText("auth-title", peer ? "Session changed in another tab." : "Local API unavailable.");
  setText("auth-description", peer ? "Check the current sign-in status to continue." :
    "Sign-in status cannot be checked right now, so diagnostic data is hidden. Retry after the local service is available.");
  setText("auth-retry", peer ? "Check sign-in status" : "Retry connection");
  if (peer) byId("auth-error").hidden = true;
  else setAuthError("The local API could not be reached. No current system or storage data is shown.");
  setConnectionState(peer ? "Check sign-in status" : "API unavailable", "unavailable");
  if (moveFocus) byId("auth-title").focus({ preventScroll: true });
}

let authViewGeneration = 0;
let panelSessionChannel;
try {
  if (typeof BroadcastChannel === "function") panelSessionChannel = new BroadcastChannel("phantowd-panel-session");
} catch {
  // Sign-in status remains available through the existing first-party API.
}
panelSessionChannel?.addEventListener("message", (event) => {
  if (event.data !== "session-changed") return;
  if (!byId("dashboard-content").hidden || byId("auth-panel").hidden) showAuthUnavailable(true);
  else authViewGeneration++;
});

function announcePanelSessionChange() {
  panelSessionChannel?.postMessage("session-changed");
}

async function updateAuthView({ refresh = true, notice = "", current = () => true, signal } = {}) {
  const generation = ++authViewGeneration;
  let status;
  try {
    status = await fetchJSON("/api/v1/auth/status", { signal });
  } catch (failure) {
    if (generation === authViewGeneration && current()) throw failure;
    return;
  }
  if (generation !== authViewGeneration || !current()) return;
  const authPanel = byId("auth-panel");
  const dashboard = byId("dashboard-content");
  const logout = byId("logout");
  const form = byId("auth-form");
  const password = byId("auth-password");
  const submit = byId("auth-submit");
  const authError = byId("auth-error");
  const focused = document.activeElement;
  const leavingAuth = authPanel.contains(focused);
  const leavingDashboard = dashboard.contains(focused) || logout === focused;
  const leavingRetry = byId("auth-retry") === focused;
  authError.hidden = true;
  form.hidden = false;
  byId("auth-retry").hidden = true;

  if (status.authenticated) {
    authPanel.hidden = true;
    dashboard.hidden = false;
    logout.hidden = false;
    setConnectionState("Authenticated", "loading");
    if (leavingAuth) byId("page-title").focus({ preventScroll: true });
    if (refresh) await refreshSnapshot();
    return;
  }

  dashboard.hidden = true;
  clearSnapshot("Sign in to view a current diagnostic snapshot.");
  clearGPTObservation("Sign in to run a manual GPT metadata observation.");
  clearPasswordFields();
  clearServicePolicy();
  clearSavedPolicy();
  clearPolicyDraft();
  clearISCSIPreview();
  logout.hidden = true;
  authPanel.hidden = false;
  form.dataset.mode = status.setup_required ? "setup" : "login";
  setText("auth-title", status.setup_required ? "Set up your administrator account." : "Sign in to PhantoWD.");
  setText("auth-description", status.setup_required ?
    "This initial account is stored in the configured system-state directory. Use at least 15 characters; a longer passphrase is better." :
    "Enter your local administrator credentials to view the system snapshot.");
  submit.textContent = status.setup_required ? "Create account" : "Sign in";
  password.autocomplete = status.setup_required ? "new-password" : "current-password";
  password.value = "";
  setConnectionState("Sign-in required");
  if (notice) setAuthError(notice);
  if (leavingDashboard || leavingRetry) byId("auth-title").focus({ preventScroll: true });
}

async function recheckRefusedSession(notice, recheck = true) {
  showAuthUnavailable();
  if (!recheck) return;
  const check = updateAuthView({ refresh: false, notice });
  const generation = authViewGeneration;
  try {
    await check;
  } catch {
    if (generation === authViewGeneration) showAuthUnavailable();
    return;
  }
  if (generation === authViewGeneration && !byId("dashboard-content").hidden) {
    await refreshSnapshot({ recheckSession: false });
  }
}

byId("auth-retry").addEventListener("click", async () => {
  const retry = byId("auth-retry");
  if (retry.getAttribute("aria-disabled") === "true") return;
  setButtonBusy(retry, true);
  setConnectionState("Checking local API…", "loading");
  try {
    await updateAuthView();
  } catch {
    showAuthUnavailable();
  } finally {
    setButtonBusy(retry, false);
  }
});

byId("auth-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = byId("auth-form");
  const submit = byId("auth-submit");
  if (submit.getAttribute("aria-disabled") === "true") return;
  const error = byId("auth-error");
  const username = byId("auth-username").value;
  const password = byId("auth-password").value;
  const route = form.dataset.mode === "setup" ? "/api/v1/auth/setup" : "/api/v1/auth/login";
  if (route === "/api/v1/auth/setup" && [...password].length < 15) {
    setAuthError("Use a passphrase with at least 15 characters.");
    return;
  }
  if (new TextEncoder().encode(password).length > 1024) {
    setAuthError("The password is longer than the 1024-byte limit.");
    return;
  }
  authViewGeneration++;
  setButtonBusy(submit, true);
  error.hidden = true;
  try {
    const response = await fetch(route, {
      method: "POST",
      headers: { Accept: "application/json", "Content-Type": "application/json" },
      credentials: "same-origin",
      cache: "no-store",
      body: JSON.stringify({ username, password }),
    });
    if (!response.ok) {
      const message = response.status === 400 ? "Check the username and password requirements." :
        response.status === 401 ? "The username or password is not correct." :
          response.status === 409 ? "Account setup is no longer available. Reload and sign in." :
            response.status === 429 ? "Too many attempts. Wait one minute before trying again." :
              "The authentication service is temporarily unavailable.";
      throw new Error(message);
    }
    byId("auth-password").value = "";
    await updateAuthView();
  } catch (failure) {
    setAuthError(failure instanceof Error ? failure.message : "Authentication request failed.");
  } finally {
    setButtonBusy(submit, false);
  }
});

let logoutBusy = false;
async function signOut(all = false) {
  if (logoutBusy || passwordBusy) return;
  logoutBusy = true;
  authViewGeneration++;
  clearSnapshot("Signing out. Previous diagnostic observations were cleared.");
  clearServicePolicy();
  clearSavedPolicy();
  clearPolicyDraft();
  clearISCSIPreview();
  clearPasswordFields();
  const logout = byId("logout");
  setButtonBusy(logout, true);
  setButtonBusy(byId("logout-all"), true);
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 10000);
  let outcome = "before-submit";
  try {
    const sessionResponse = await fetch("/api/v1/auth/session", { credentials: "same-origin", cache: "no-store", signal: controller.signal });
    if (!sessionResponse.ok) throw new Error("Session unavailable");
    const session = await sessionResponse.json();
    if (typeof session.csrf_token !== "string" || session.csrf_token.length !== 43) throw new Error("Session unavailable");
    outcome = "submitted";
    const response = await fetch(all ? "/api/v1/auth/logout-all" : "/api/v1/auth/logout", {
      method: "POST",
      headers: { Accept: "application/json", "X-PhantoWD-CSRF": session.csrf_token },
      credentials: "same-origin",
      cache: "no-store",
      signal: controller.signal,
    });
    if (!response.ok) throw new Error("Could not safely end the session.");
    outcome = "confirmed";
    announcePanelSessionChange();
    await updateAuthView();
  } catch {
    if (outcome === "submitted") announcePanelSessionChange();
    showAuthUnavailable();
    if (outcome === "confirmed") {
      setAuthError(`${all ? "All panel sessions ended." : "Signed out."} Reconnect to check sign-in status.`);
    } else if (outcome === "before-submit") {
      setAuthError("Session check failed before sign-out. Reconnect and verify your sign-in.");
    } else {
      setAuthError("Sign-out outcome could not be confirmed. Reconnect and check sign-in status before trying again.");
    }
  } finally {
    clearTimeout(timeout);
    setButtonBusy(logout, false);
    setButtonBusy(byId("logout-all"), false);
    logoutBusy = false;
  }
}
byId("logout").addEventListener("click", () => signOut(false));
byId("logout-all").addEventListener("click", () => signOut(true));

let passwordBusy = false;
function clearPasswordFields() {
  for (const id of ["password-current", "password-new", "password-confirm"]) byId(id).value = "";
}

byId("password-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  if (passwordBusy || logoutBusy) return;
  const currentPassword = byId("password-current").value;
  const newPassword = byId("password-new").value;
  const confirmation = byId("password-confirm").value;
  if (!currentPassword || [...newPassword].length < 15 || newPassword !== confirmation || newPassword === currentPassword ||
      [currentPassword, newPassword].some((p) => new TextEncoder().encode(p).length > 1024)) {
    setText("password-status", "Check the current password, use a different new passphrase of 15+ characters (at most 1024 UTF-8 bytes), and repeat it exactly.");
    return;
  }
  passwordBusy = true;
  authViewGeneration++;
  clearSnapshot("Changing credentials. Previous diagnostic observations were cleared.");
  clearPasswordFields();
  clearServicePolicy();
  clearSavedPolicy();
  clearPolicyDraft();
  clearISCSIPreview();
  for (const id of ["password-submit", "logout", "logout-all"]) setButtonBusy(byId(id), true);
  setText("password-status", "Verifying and saving the new password…");
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 10000);
  let outcome = "before-submit";
  const confirmedNotice = "Password changed. All panel sessions ended. Sign in with the new password.";
  try {
    const sessionResponse = await fetch("/api/v1/auth/session", { credentials: "same-origin", cache: "no-store", signal: controller.signal });
    if (!sessionResponse.ok) throw new Error("Session unavailable");
    const session = await sessionResponse.json();
    if (typeof session.csrf_token !== "string" || session.csrf_token.length !== 43) throw new Error("Session unavailable");
    outcome = "submitted";
    const response = await fetch("/api/v1/auth/password", {
      method: "POST", headers: { Accept: "application/json", "Content-Type": "application/json", "X-PhantoWD-CSRF": session.csrf_token },
      credentials: "same-origin", cache: "no-store", signal: controller.signal,
      body: JSON.stringify({ current_password: currentPassword, new_password: newPassword }),
    });
    const result = await response.json();
    if (!response.ok) {
      const message = response.status === 401 && result.error === "current_password_invalid" ? "Current password is not correct. No password was changed." :
        response.status === 422 && result.error === "new_password_invalid" ? "The new password does not meet the requirements. No password was changed." :
          response.status === 429 && result.error === "password_change_rate_limited" ? "Too many attempts. Wait one minute before trying again." : "";
      if (message) {
        setText("password-status", message);
        return;
      }
      throw new Error("Unconfirmed password change");
    }
    if (result.password_changed !== true || result.reauthentication_required !== true || result.all_panel_sessions_revoked !== true) {
      throw new Error("Invalid confirmation");
    }
    outcome = "confirmed";
    announcePanelSessionChange();
    await updateAuthView({ refresh: false, notice: confirmedNotice });
  } catch {
    if (outcome === "submitted") announcePanelSessionChange();
    showAuthUnavailable();
    if (outcome === "confirmed") {
      setAuthError(confirmedNotice);
    } else if (outcome === "before-submit") {
      setAuthError("Session check failed before password submission. Reconnect and verify your sign-in.");
    } else {
      setAuthError("Password-change outcome could not be confirmed. Reconnect and try signing in with the new password before changing it again. If account storage is unavailable, stop and reconcile it.");
    }
  } finally {
    clearTimeout(timeout);
    clearPasswordFields();
    for (const id of ["password-submit", "logout", "logout-all"]) setButtonBusy(byId(id), false);
    passwordBusy = false;
  }
});

// Standalone desired-policy builder: no current configuration is loaded,
// no draft is persisted, and no activation route exists here.
const policyFields = ["uuid", "name", "path", "user", "smb-access", "nfs-enabled", "export-id", "network", "nfs-access", "squash", "uid", "gid", "security"];
let policyGeneration = 0;
let policyBusy = false;
const requirementLabels = {
  runtime_volume_identity: "Prove the expected volume is present, unique and compatible.",
  path_and_mount_containment: "Verify paths stay within the qualified mounted filesystem.",
  unix_accounts_and_effective_access: "Provision file-service accounts and verify effective filesystem permissions.",
  durable_configuration: "Provision durable configuration and recovery.",
  service_activation_lifecycle: "Qualify service activation, failure handling and rollback.",
  cross_protocol_access_review: "Review SMB and NFS access independently; SMB grants do not restrict NFS.",
  cross_protocol_path_overlap: "Configured SMB/NFS paths overlap on the same volume. Choose separate folders for new SMB and NFS shares.",
  auth_sys_network_trust: "AUTH_SYS requires trusted clients and network; it does not cryptographically verify client IDs.",
  kerberos_provisioning: "Provision Kerberos before using this security flavor.",
};

function invalidatePolicyPreview(message = "Draft changed. Validate again to see a current preview.") {
  invalidateServiceDraft();
  policyGeneration++;
  byId("policy-result").hidden = true;
  byId("policy-error").hidden = true;
  setText("policy-samba", "");
  setText("policy-nfs", "");
  byId("policy-requirements").replaceChildren();
  setText("policy-status", message);
}

function syncPolicyNFS() {
  const enabled = byId("policy-nfs-enabled").value === "on";
  byId("policy-nfs-fields").hidden = !enabled;
  byId("policy-nfs-fields").disabled = !enabled;
  byId("policy-smb-fields").hidden = enabled;
  byId("policy-smb-fields").disabled = enabled;
  renderServiceFolderConflict();
}

function clearPolicyDraft() {
  invalidatePolicyPreview("No proposal validated.");
  const defaults = { "smb-access": "ro", "nfs-enabled": "off", "nfs-access": "ro", squash: "all", uid: "65534", gid: "65534", security: "sys" };
  for (const field of policyFields) byId(`policy-${field}`).value = defaults[field] ?? "";
  workspace?.useRegisteredVolume();
  syncPolicyNFS();
}

function buildPolicyProposal() {
  const value = (field) => byId(`policy-${field}`).value;
  const nfsSelected = value("nfs-enabled") === "on";
  const shares = {
    format: "phantowd-share-config", schema_version: 1, revision: 1,
    volumes: [{ id: "draft-volume", filesystem_uuid: value("uuid") }],
    users: nfsSelected ? [] : [{ id: "draft-user", name: value("user") }],
    shares: nfsSelected ? [] : [{ id: "draft-share", name: value("name"), volume_id: "draft-volume", relative_path: value("path"), grants: [{ user_id: "draft-user", access: value("smb-access") }] }],
  };
  const nfs = { format: "phantowd-nfs-policy", schema_version: 1, revision: 1, volume_revision: 1, exports: [] };
  if (nfsSelected) {
    const numericID = (field) => {
      const raw = value(field);
      if (!/^[1-9][0-9]*$/.test(raw) || Number(raw) > 4294967294) throw new Error("Anonymous UID and GID must be whole numbers from 1 to 4294967294.");
      return Number(raw);
    };
    nfs.exports.push({ id: value("export-id"), volume_id: "draft-volume", relative_path: value("path"), clients: [{ network: value("network"), access: value("nfs-access"), squash: value("squash"), anonymous_uid: numericID("uid"), anonymous_gid: numericID("gid"), security: value("security") }] });
  }
  return { shares, nfs };
}

function validatePolicyPreview(preview) {
  if (preview?.schema_version !== 1 || preview.scope !== "desired-policy-only" ||
      ["persisted", "applied", "runtime_validated", "activation_available"].some((key) => preview[key] !== false) ||
      !Array.isArray(preview.requirements) || preview.requirements.length > 16 ||
      !preview.requirements.every((key) => Object.hasOwn(requirementLabels, key)) ||
      !["runtime_volume_identity", "path_and_mount_containment", "unix_accounts_and_effective_access", "durable_configuration", "service_activation_lifecycle"].every((key) => preview.requirements.includes(key)) ||
      typeof preview.samba?.samba_share_sections !== "string" || typeof preview.nfs?.exports_table !== "string" ||
      preview.samba.samba_share_sections.length > 65536 || preview.nfs.exports_table.length > 65536) {
    throw new Error("The API returned an unsupported preview. Nothing was applied.");
  }
}

function renderPolicyPreview(preview) {
  validatePolicyPreview(preview);
  for (const requirement of preview.requirements) {
    const item = document.createElement("li");
    item.textContent = requirementLabels[requirement];
    byId("policy-requirements").append(item);
  }
  setText("policy-samba", preview.samba.samba_share_sections || "No SMB sections.");
  setText("policy-nfs", preview.nfs.exports_table || "No NFS exports.");
  byId("policy-result").hidden = false;
  setText("policy-status", "Desired-policy validation passed. Not saved or applied; runtime access remains unverified.");
}

async function submitPolicyProposal(event) {
  event.preventDefault();
  if (policyBusy) return;
  invalidatePolicyPreview("Validating the proposal...");
  const generation = policyGeneration;
  const button = byId("policy-submit");
  policyBusy = true;
  button.disabled = true;
  button.setAttribute("aria-busy", "true");
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 10000);
  try {
    const body = JSON.stringify(buildPolicyProposal());
    if (new TextEncoder().encode(body).length > 524544) throw new Error("The proposal exceeds the request size limit.");
    const sessionResponse = await fetch("/api/v1/auth/session", { method: "GET", credentials: "same-origin", cache: "no-store", headers: { Accept: "application/json" }, signal: controller.signal });
    if (sessionResponse.status === 401) {
      const failure = new Error("Session expired. Sign in again."); failure.status = 401; throw failure;
    }
    if (!sessionResponse.ok) throw new Error("Cannot verify the session. Retry after signing in.");
    const session = await sessionResponse.json();
    if (typeof session.csrf_token !== "string" || !session.csrf_token) throw new Error("The session token is unavailable.");
    if (generation !== policyGeneration) return;
    const response = await fetch("/api/v1/file-services/preview", {
      method: "POST", credentials: "same-origin", cache: "no-store", signal: controller.signal,
      headers: { Accept: "application/json", "Content-Type": "application/json", "X-PhantoWD-CSRF": session.csrf_token }, body,
    });
    if (generation !== policyGeneration) return;
    if (!response.ok) {
      const message = response.status === 422 ? "Policy rejected. Check UUIDs, relative path, username, access and canonical client CIDR. No service was changed." :
        response.status === 401 ? "Session expired. Sign in again." :
          response.status === 403 ? "Session security check failed. Reload and sign in again." :
            response.status === 503 ? "Preview service busy. Retry shortly." : "The proposal could not be validated. Nothing was applied.";
      const failure = new Error(message); failure.status = response.status; throw failure;
    }
    const preview = await response.json();
    if (generation !== policyGeneration) return;
    renderPolicyPreview(preview);
  } catch (failure) {
    if (generation !== policyGeneration) return;
    if (failure?.status === 401) {
      await recheckRefusedSession("Session expired. Sign in again.");
    } else {
      setText("policy-error", failure?.name === "AbortError" ? "Preview timed out. Retry; nothing was applied." : failure instanceof Error ? failure.message : "Preview unavailable. Nothing was applied.");
      byId("policy-error").hidden = false;
      setText("policy-status", "No current validated preview.");
    }
  } finally {
    clearTimeout(timeout);
    policyBusy = false;
    button.disabled = false;
    button.removeAttribute("aria-busy");
  }
}

let savedGeneration = 0;
let savedController = null;

function clearSavedPolicy(message = "Not loaded. No stored configuration is shown.") {
  savedGeneration += 1;
  savedController?.abort();
  savedController = null;
  byId("saved-result").hidden = true;
  byId("saved-shares").replaceChildren();
  setText("saved-summary", "");
  setText("saved-status", message);
  byId("saved-load").disabled = false;
  byId("saved-load").removeAttribute("aria-busy");
}

function validateSavedPolicy(response) {
  const invalid = () => { throw new Error("unsupported saved policy"); };
  if (response?.schema_version !== 1 || response.scope !== "stored-desired-share-policy-only" ||
      typeof response.initialized !== "boolean" || response.runtime_validated !== false || response.activation_available !== false) invalid();
  if (!response.initialized) {
    if (response.configuration !== null) invalid();
    return null;
  }
  const c = response.configuration;
  if (!c || c.format !== "phantowd-share-config" || c.schema_version !== 1 || !Number.isSafeInteger(c.revision) || c.revision < 1 ||
      !Array.isArray(c.volumes) || c.volumes.length > 16 || !Array.isArray(c.users) || c.users.length > 128 || !Array.isArray(c.shares) || c.shares.length > 128) invalid();
  const text = (value, max) => typeof value === "string" && value.length > 0 && value.length <= max;
  const id = (value) => text(value, 64) && /^[a-z][a-z0-9-]*$/.test(value);
  const volumes = new Map();
  const uuids = new Set();
  const users = new Map();
  const names = new Set();
  for (const v of c.volumes) {
    if (!v || !id(v.id) || volumes.has(v.id) || typeof v.filesystem_uuid !== "string" ||
        !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(v.filesystem_uuid) ||
        v.filesystem_uuid === "00000000-0000-0000-0000-000000000000" || uuids.has(v.filesystem_uuid)) invalid();
    volumes.set(v.id, v); uuids.add(v.filesystem_uuid);
  }
  for (const u of c.users) {
    if (!u || !id(u.id) || users.has(u.id) || !text(u.name, 32) || !/^[a-z][a-z0-9_-]*$/.test(u.name) || names.has(u.name)) invalid();
    users.set(u.id, u.name); names.add(u.name);
  }
  const shareIDs = new Set();
  const shareNames = new Set();
  for (const s of c.shares) {
    if (!s || !id(s.id) || shareIDs.has(s.id) || !text(s.name, 80) || shareNames.has(s.name.toLowerCase()) || !volumes.has(s.volume_id) ||
        !text(s.relative_path, 1024) || !Array.isArray(s.grants) || s.grants.length === 0 || s.grants.length > 128) invalid();
    shareIDs.add(s.id); shareNames.add(s.name.toLowerCase());
    const granted = new Set();
    for (const g of s.grants) {
      if (!g || !users.has(g.user_id) || granted.has(g.user_id) || !["ro", "rw"].includes(g.access)) invalid();
      granted.add(g.user_id);
    }
  }
  return { config: c, volumes, users };
}

function renderSavedPolicy(response) {
  const parsed = validateSavedPolicy(response);
  if (parsed === null) {
    setText("saved-status", "Storage is configured, but no share policy has been initialized. This is not an empty saved configuration.");
    return;
  }
  const { config, volumes, users } = parsed;
  const rows = config.shares.map((share) => {
    const row = document.createElement("li");
    const title = document.createElement("strong"); title.textContent = share.name;
    const path = document.createElement("span"); path.textContent = `${share.volume_id} / ${share.relative_path}`;
    const identity = document.createElement("span"); identity.textContent = `Expected filesystem UUID: ${volumes.get(share.volume_id).filesystem_uuid}`;
    const grants = document.createElement("details");
    const summary = document.createElement("summary"); summary.textContent = `${share.grants.length} desired access grant(s)`;
    const access = document.createElement("p");
    access.textContent = share.grants.map((grant) => `${users.get(grant.user_id)}: ${grant.access === "ro" ? "read only" : "read and write"}`).join("; ");
    grants.append(summary, access); row.append(title, path, identity, grants);
    return row;
  });
  byId("saved-shares").replaceChildren(...rows);
  setText("saved-summary", `Revision ${config.revision} · ${config.volumes.length} volume(s) · ${config.users.length} user(s) · ${config.shares.length} share(s)`);
  setText("saved-status", config.shares.length === 0 ? "Saved configuration loaded: no shares are defined. No service was changed." : "Saved configuration loaded. Runtime access has not been verified; no service was changed.");
  byId("saved-result").hidden = false;
}

async function loadSavedPolicy() {
  if (savedController) return;
  clearSavedPolicy("Loading saved configuration… Previous values were cleared.");
  const generation = savedGeneration;
  const controller = new AbortController();
  savedController = controller;
  const button = byId("saved-load");
  button.disabled = true; button.setAttribute("aria-busy", "true");
  const timeout = setTimeout(() => controller.abort(), 10000);
  try {
    const response = await fetch("/api/v1/shares/configuration", { method: "GET", credentials: "same-origin", cache: "no-store", headers: { Accept: "application/json" }, signal: controller.signal });
    if (generation !== savedGeneration) return;
    if (response.status === 401) {
      await recheckRefusedSession("Session expired. Sign in again.");
      return;
    }
    if (!response.ok) {
      const body = await response.json().catch(() => ({}));
      if (generation !== savedGeneration) return;
      setText("saved-status", response.status === 503 && body.error === "share_configuration_not_configured" ?
        "Configuration storage is not connected in this build. No saved policy is available through the API." :
        "Saved configuration is unavailable or busy. No previous values are shown; retry later. No service was changed.");
      return;
    }
    const body = await response.json();
    if (generation !== savedGeneration) return;
    renderSavedPolicy(body);
  } catch (failure) {
    if (generation !== savedGeneration) return;
    setText("saved-status", failure?.name === "AbortError" ? "Configuration read timed out. No saved values are shown." : "Saved configuration could not be verified. No saved values are shown.");
  } finally {
    clearTimeout(timeout);
    if (generation === savedGeneration) {
      savedController = null;
      button.disabled = false; button.removeAttribute("aria-busy");
    }
  }
}

byId("saved-load").addEventListener("click", loadSavedPolicy);
byId("service-load").addEventListener("click", loadServicePolicy);
byId("service-prepare").addEventListener("click", prepareServiceAddition);
byId("service-save").addEventListener("click", saveServiceChange);
byId("service-target").addEventListener("change", selectServiceTarget);
byId("service-member").addEventListener("change", selectServiceMember);
byId("service-action").addEventListener("change", selectServiceAction);
byId("service-edit-preview").addEventListener("click", prepareServiceEdit);
byId("service-backup-download").addEventListener("click", exportServiceBackup);
byId("service-restore-preview").addEventListener("click", previewServiceRestore);
byId("service-restore-file").addEventListener("change", () => { policyGeneration++; invalidateServiceDraft(); });
byId("policy-form").addEventListener("submit", submitPolicyProposal);
byId("policy-form").addEventListener("input", () => { invalidatePolicyPreview(); syncPolicyNFS(); });
byId("policy-form").addEventListener("change", () => { invalidatePolicyPreview(); syncPolicyNFS(); });
byId("policy-clear").addEventListener("click", clearPolicyDraft);
byId("refresh").addEventListener("click", refreshSnapshot);
window.addEventListener("offline", () => {
  if (byId("dashboard-content").hidden || logoutBusy || passwordBusy) return;
  clearDiagnosticSnapshot("The browser reported a network interruption. Refresh the snapshot to check the NAS.");
  setConnectionState("Refresh required", "unavailable");
});
byId("nas-restore-preview").addEventListener("click", previewNASRestore);
byId("nas-restore-save").addEventListener("click", saveNASRestore);
byId("nas-restore-file").addEventListener("change", () => {
  policyGeneration++;
  invalidateServiceDraft();
  if (nasRestoreState.attempted === null) {
    setText("nas-restore-status", byId("nas-restore-file").files?.length === 1 ?
      "Backup selected. Review its changes before saving." : "Choose a complete NAS backup to review.");
  }
});
byId("nas-load").addEventListener("click", loadNASPolicySummary);
byId("runtime-status-load").addEventListener("click", loadServiceRuntimeStatus);
byId("volume-space-load").addEventListener("click", loadVolumeSpace);
byId("account-review-load").addEventListener("click", loadAccountReview);
byId("samba-disable-cancel").addEventListener("click", cancelSambaDisable);
byId("samba-disable-form").addEventListener("submit", disableSambaAccess);
byId("samba-sessions-load").addEventListener("click", loadSambaSessions);
byId("nas-backup").addEventListener("click", exportNASPolicyBackup);
byId("support-download").addEventListener("click", exportSupportSnapshot);
byId("gpt-observe").addEventListener("click", observeGPTMetadata);
byId("network-observe").addEventListener("click", observeNetwork);
byId("network-trial-load").addEventListener("click", () => manageNetworkTrial("load"));
byId("network-trial-start").addEventListener("click", () => manageNetworkTrial("start"));
byId("network-trial-confirm").addEventListener("click", () => manageNetworkTrial("confirm"));
updateAuthView().catch(showAuthUnavailable);

byId("iscsi-load").addEventListener("click", loadISCSIPolicy);
byId("iscsi-form").addEventListener("submit", submitISCSIPreview);
byId("iscsi-document").addEventListener("input", () => retireISCSIPreview());
byId("iscsi-clear").addEventListener("click", clearISCSIPreview);
byId("iscsi-draft-add").addEventListener("click", event => submitISCSIPreview(event, true));
byId("iscsi-review-save").addEventListener("click", reviewISCSIDraftSave);
for (const field of iscsiDraftFields) byId(`iscsi-draft-${field}`).addEventListener("input", () => {
  if (field === "action") byId("iscsi-draft-lun-number").value = byId("iscsi-draft-action").value === "lun" ? "" : "0";
  retireISCSIPreview();
});

byId("iscsi-edit-submit").addEventListener("click", event => submitISCSIPreview(event, false, true));
for (const field of iscsiEditFields) byId(`iscsi-edit-${field}`).addEventListener("input", () => retireISCSIPreview());
