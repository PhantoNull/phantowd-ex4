// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

"use strict";

// Desired-state editing and authenticated service diagnostics and controls.
const servicePath = "/api/v1/file-services/configuration";
const nasPolicyRecoveryMessage = "NAS configuration requires recovery. Check management status at the root console, then reconcile the saved configuration.";
const nasSummaryState = { generation: 0, controller: null, busy: false };
const nasSummaryFields = [
  ["volumes", "Volume references", 16], ["users", "User references", 128],
  ["smb_shares", "SMB shares", 128], ["nfs_exports", "NFS exports", 128],
  ["iscsi_targets", "iSCSI targets", 16], ["iscsi_backings", "iSCSI backing definitions", 64],
  ["iscsi_luns", "iSCSI LUN mappings", 64],
];

const runtimeStatusState = { controller: null, observation: null };
let volumeSpaceRequest = null;
let volumeSpaceSummary = null;
let accountReviewRequest = null;
let sambaDisableSelection = null;
let sambaDisableRequest = null;
let sambaSessionsRequest = null;
const desiredAccountLabels = new Map([["disabled", "Disabled"], ["enabled", "Enabled"]]);
const nativeAccountLabels = new Map([
  ["pending", "Pending"], ["confirmed", "Confirmed"], ["review-required", "Review required"],
]);
const sambaAccountLabels = new Map([
  ...desiredAccountLabels, ["not-enrolled", "No journal"], ["pending", "Pending"], ["review-required", "Review required"],
]);
const runtimeStatusServices = [["smb", "SMB"], ["nfs", "NFSv3"], ["iscsi", "iSCSI"]];
const runtimeStatusLabels = new Map([
  ["inactive", "Inactive"], ["starting", "Starting"], ["admitted", "Running"],
  ["transitioning", "Transition in progress"], ["review_required", "Review required"], ["stopped", "Stopped"],
]);
const runtimeReviewLabels = new Map([
  ["storage_unverified", "approved storage could not be verified"],
  ["cooling_unverified", "board cooling could not be verified"],
  ["samba_journal_unresolved", "a Samba account operation requires review"],
  ["smb_nfs_paths_overlap", "choose separate folders for SMB and NFS"],
]);
const updateTrialLabels = new Map([
  ["unavailable", "Status unavailable"], ["no_trial", "No trial recorded"],
  ["awaiting_confirmation", "Awaiting confirmation"],
  ["candidate_confirmed", "Current boot matches the candidate confirmation"],
  ["fallback_confirmed", "Current boot matches the fallback confirmation"],
  ["review_required", "Review required"], ["publication_interrupted", "Review required (interrupted record publication)"],
  ["candidate_boot_unrecorded", "Review required (candidate boot was not recorded)"],
  ["candidate_confirmation_expired", "Review required (candidate confirmation deadline passed)"],
  ["fallback_confirmation_historical", "Review required (fallback was confirmed on a previous boot)"],
]);
const updateTrialReviewStates = new Set(["review_required", "publication_interrupted", "candidate_boot_unrecorded",
  "candidate_confirmation_expired", "fallback_confirmation_historical"]);
const stateMediaLabels = new Map([
  ["unavailable", "Status unavailable"],
  ["space_available", "Space available"],
  ["no_available_blocks", "No space outside the filesystem reserve"],
  ["no_free_inodes", "No free file entries"],
  ["read_only", "Read-only filesystem"],
]);
const volumeStatusLabels = new Map([
  ["no_available_blocks", "No space for new files"],
  ["no_free_inodes", "File limit reached"],
  ["read_only", "Read only"],
]);

const coolingGateLabels = new Map([
  ["verification_required", "Startup verification required before data services can start"],
  ["qemu_research", "QEMU research profile"],
  ["admission_lost", "Verification lost. Data service admission remains blocked for this boot even if readings return."],
]);

function clearServiceRuntimeStatus() {
  workspace?.serviceStatus();
  workspace?.runtimeDetails(false);
  runtimeStatusState.controller?.abort();
  runtimeStatusState.controller = null;
  runtimeStatusState.observation = null;
  setButtonBusy(byId("runtime-status-load"), false);
  byId("runtime-status-services").replaceChildren();
  byId("runtime-status-services").hidden = true;
  setText("runtime-status-message", "Status has not been checked.");
}

function describeVolumeUsage(usage) {
  const available = BigInt(usage.available_bytes).toLocaleString();
  const inodes = BigInt(usage.free_inodes).toLocaleString();
  return `${available} bytes free outside reserve · ${inodes} free file entries`;
}

function formatVolumeBytes(bytes) {
  const units = ["bytes", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"];
  let scale = 0;
  let divisor = 1n;
  while (scale < units.length - 1 && bytes >= divisor * 1024n) {
    divisor *= 1024n;
    scale++;
  }
  const amount = new Intl.NumberFormat(undefined, { maximumFractionDigits: scale === 0 ? 0 : 1 })
    .format(Number(bytes) / Number(divisor));
  return `${amount} ${units[scale]}`;
}

function clearVolumeSpace() {
  workspace?.capacityStatus();
  volumeSpaceRequest?.abort();
  volumeSpaceRequest = null;
  volumeSpaceSummary = null;
  setButtonBusy(byId("volume-space-load"), false);
  const list = byId("volume-space-results");
  list.replaceChildren();
  list.hidden = true;
  setText("volume-space-message", "");
}

function clearServiceDiagnostics() {
  clearServiceRuntimeStatus();
  clearVolumeSpace();
  clearAccountReview();
  clearSambaSessions();
}

function clearAccountReview() {
  workspace?.accountDetails(false);
  workspace?.clearAccountFolders();
  accountReviewRequest?.abort();
  accountReviewRequest = null;
  setButtonBusy(byId("account-review-load"), false);
  sambaDisableRequest?.abort();
  sambaDisableRequest = null;
  hideSambaDisable();
  setText("samba-disable-result", "");
  byId("account-review-rows").replaceChildren();
  byId("account-review-results").hidden = true;
  setText("account-review-message", "Accounts have not been loaded.");
}

function hideSambaDisable() {
  sambaDisableSelection = null;
  byId("samba-disable-form").hidden = true;
  byId("samba-disable-cancel").disabled = false;
  setButtonBusy(byId("samba-disable-submit"), false);
  setText("samba-disable-confirmation", "");
}

function cancelSambaDisable() {
  if (sambaDisableRequest || !sambaDisableSelection) return;
  const trigger = sambaDisableSelection.trigger;
  hideSambaDisable();
  trigger.focus();
}

function showSambaDisable(trigger, account, registryRevision) {
  if (sambaDisableRequest || accountReviewRequest || logoutBusy || passwordBusy ||
      byId("dashboard-content").hidden) return;
  sambaDisableSelection = { trigger, account, registryRevision };
  setText("samba-disable-result", "");
  setText("samba-disable-confirmation",
    `Disable Samba access for ${account.name}? Their current file transfers may be interrupted.`);
  byId("samba-disable-form").hidden = false;
  byId("samba-disable-cancel").focus();
}

async function disableSambaAccess(event) {
  event.preventDefault();
  if (sambaDisableRequest || !sambaDisableSelection || logoutBusy || passwordBusy ||
      byId("dashboard-content").hidden) return;
  const { account, registryRevision } = sambaDisableSelection;
  const controller = new AbortController();
  sambaDisableRequest = controller;
  const current = () => sambaDisableRequest === controller;
  const load = byId("account-review-load");
  setButtonBusy(load, true);
  setButtonBusy(byId("samba-disable-submit"), true);
  byId("samba-disable-cancel").disabled = true;
  setText("samba-disable-result", "Disabling Samba access…");
  // Allow the 78-second HTTP budget and the initial session request.
  const timer = setTimeout(() => controller.abort(), 83000);
  const request = (path, options = {}) => untilRequestCanceled(controller.signal, async () => {
    const response = await fetch(path, { ...options, credentials: "same-origin", cache: "no-store", signal: controller.signal });
    if (!response.ok) {
      const failure = Object.assign(new Error("Samba request unavailable"), { status: response.status });
      try { Promise.resolve(response.body?.cancel()).catch(() => {}); } catch { /* preserve HTTP status */ }
      throw failure;
    }
    return readDiagnosticJSON(response, 1024, controller.signal);
  });
  let message = "Disable outcome unavailable. Load accounts to verify the current state.";
  try {
    const session = await request("/api/v1/auth/session");
    if (!current() || controller.signal.aborted || logoutBusy || passwordBusy) return;
    if (typeof session.csrf_token !== "string" || session.csrf_token.length !== 43) throw new Error("session unavailable");
    const result = await request("/api/v1/nas-services/samba-disable", {
      method: "POST",
      headers: { Accept: "application/json", "Content-Type": "application/json", "X-PhantoWD-CSRF": session.csrf_token },
      body: JSON.stringify({ account_id: account.id, registry_revision: registryRevision, journal_revision: account.samba_revision }),
    });
    if (result?.account_id !== account.id || result.registry_revision !== registryRevision || result.status !== "disabled" ||
        result.journal_revision !== String(BigInt(account.samba_revision) + 2n)) throw new Error("unexpected disable outcome");
    message = `Samba access disabled for ${account.name}. Load accounts to see the current state.`;
  } catch (failure) {
    if (!current()) return;
    if (failure?.status === 401) {
      await recheckRefusedSession("Session expired. Sign in again to check the Samba account.");
    } else if (failure?.status === 409) {
      message = "Account state changed. Load accounts before choosing an action.";
    }
  } finally {
    clearTimeout(timer);
    if (current()) {
      sambaDisableRequest = null;
      clearAccountReview();
      clearSambaSessions();
      setText("samba-disable-result", message);
      load.focus();
    }
  }
}

function validAccountRevision(value) {
  return typeof value === "string" && /^[1-9][0-9]{0,19}$/.test(value) && BigInt(value) <= 18446744073709551615n;
}

function validAccountReview(review) {
  if (review?.schema_version !== 1 || review.scope !== "stored-account-journals" ||
      !Array.isArray(review.accounts) || review.accounts.length > 128 ||
      !validAccountRevision(review.registry_revision) || BigInt(review.registry_revision) <= BigInt(review.accounts.length)) return false;
  const ids = new Set(), names = new Set();
  for (const account of review.accounts) {
    if (!account || typeof account.id !== "string" || !/^[a-z][a-z0-9-]{0,63}$/.test(account.id) ||
        typeof account.name !== "string" || !/^[a-z][a-z0-9_-]{0,31}$/.test(account.name) ||
        ids.has(account.id) || names.has(account.name) ||
        !desiredAccountLabels.has(account.desired_state) || !nativeAccountLabels.has(account.native_status) ||
        !sambaAccountLabels.has(account.samba_status)) return false;
    if (account.samba_status === "not-enrolled") {
      if (account.samba_revision !== undefined) return false;
    } else if (account.native_status !== "confirmed" || !validAccountRevision(account.samba_revision)) return false;
    ids.add(account.id);
    names.add(account.name);
  }
  return true;
}

function clearSambaSessions() {
  sambaSessionsRequest?.abort();
  sambaSessionsRequest = null;
  setButtonBusy(byId("samba-sessions-load"), false);
  const rows = byId("samba-sessions-results");
  rows.replaceChildren();
  rows.hidden = true;
  setText("samba-sessions-message", "");
}

async function loadSambaSessions() {
  if (sambaSessionsRequest || logoutBusy || passwordBusy || byId("dashboard-content").hidden) return;
  clearSambaSessions();
  const controller = new AbortController();
  sambaSessionsRequest = controller;
  const button = byId("samba-sessions-load");
  setButtonBusy(button, true);
  setText("samba-sessions-message", "Checking recorded Samba sessions…");
  const timer = setTimeout(() => controller.abort(), 12000);
  try {
    const report = await fetchJSON("/api/v1/nas-services/samba-session-counts", { signal: controller.signal });
    if (sambaSessionsRequest !== controller) return;
    if (report?.schema_version !== 1 || report.scope !== "recorded-samba-sessions" ||
        !Array.isArray(report.accounts) || report.accounts.length > 128 ||
        !validAccountRevision(report.registry_revision) ||
        BigInt(report.registry_revision) <= BigInt(report.accounts.length)) throw new Error("invalid session report");
    const ids = new Set();
    const rows = report.accounts.map((account) => {
      if (!account || typeof account.id !== "string" || !/^[a-z][a-z0-9-]{0,63}$/.test(account.id) ||
          ids.has(account.id) || !Number.isSafeInteger(account.recorded_sessions) ||
          account.recorded_sessions < 0 || account.recorded_sessions > 1048576) throw new Error("invalid session account");
      ids.add(account.id);
      const row = document.createElement("li");
      const count = account.recorded_sessions;
      row.textContent = `${account.id} · ${count} recorded ${count === 1 ? "session" : "sessions"}`;
      return row;
    });
    const list = byId("samba-sessions-results");
    list.replaceChildren(...rows);
    list.hidden = rows.length === 0;
    setText("samba-sessions-message", rows.length === 0 ? "No managed Samba accounts." :
      `Registry revision ${report.registry_revision}. Counts may include disconnected sessions.`);
  } catch (failure) {
    if (sambaSessionsRequest !== controller) return;
    if (failure?.status === 401) {
      await recheckRefusedSession("Session expired. Sign in again to check Samba sessions.");
    } else setText("samba-sessions-message", "Samba session counts unavailable.");
  } finally {
    clearTimeout(timer);
    if (sambaSessionsRequest === controller) {
      sambaSessionsRequest = null;
      setButtonBusy(button, false);
    }
  }
}

async function loadAccountReview() {
  if (accountReviewRequest || sambaDisableRequest || logoutBusy || passwordBusy || byId("dashboard-content").hidden) return;
  clearAccountReview();
  const controller = new AbortController();
  accountReviewRequest = controller;
  const button = byId("account-review-load");
  setButtonBusy(button, true);
  setText("account-review-message", "Loading accounts…");
  const timer = setTimeout(() => controller.abort(), 10000);
  try {
    const review = await fetchJSON("/api/v1/nas-services/account-review", { signal: controller.signal });
    if (accountReviewRequest !== controller) return;
    if (!validAccountReview(review)) throw new Error("invalid account review");
    const canDisable = (account) => account.desired_state === "enabled" && account.samba_status === "enabled";
    let liveSamba = false;
    if (review.accounts.some(canDisable)) {
      try {
        const status = await fetchJSON("/api/v1/nas-services/runtime-status", { signal: controller.signal });
        const observation = PhantoWDSupportBundle.runtimeObservation(status, Date.now());
        liveSamba = observation?.value.services.smb === "admitted";
      } catch (failure) {
        if (failure?.status === 401) throw failure;
      }
    }
    if (accountReviewRequest !== controller || controller.signal.aborted) return;
    const rows = review.accounts.map((account) => {
      const row = document.createElement("tr");
      const name = document.createElement("th");
      name.scope = "row";
      name.textContent = account.name;
      row.append(name);
      for (const value of [account.id, desiredAccountLabels.get(account.desired_state),
        nativeAccountLabels.get(account.native_status), sambaAccountLabels.get(account.samba_status)]) {
        const cell = document.createElement("td");
        cell.textContent = value;
        row.append(cell);
      }
      row.children[4].className = "account-access";
      row.children[4].dataset.status = account.samba_status;
      const folders = document.createElement("td");
      folders.className = "account-folders";
      folders.textContent = "Checking…";
      row.append(folders);
      const actions = document.createElement("td");
      if (liveSamba && canDisable(account) && !workspace?.isDemo()) {
        const disable = document.createElement("button");
        disable.type = "button";
        disable.className = "refresh-button";
        disable.textContent = "Disable…";
        disable.setAttribute("aria-label", `Disable Samba access for ${account.name}`);
        disable.setAttribute("aria-controls", "samba-disable-form");
        disable.addEventListener("click", () => showSambaDisable(disable, account, review.registry_revision));
        actions.append(disable);
      }
      row.append(actions);
      return row;
    });
    byId("account-review-rows").replaceChildren(...rows);
    byId("account-review-results").hidden = rows.length === 0;
    byId("account-review-results").classList.toggle("has-account-actions",
      liveSamba && review.accounts.some(canDisable) && !workspace?.isDemo());
    workspace?.accountDetails(rows.length > 0);
    if (rows.length) void workspace?.loadAccountFolders(review.accounts, rows);
    setText("account-review-message", rows.length === 0 ? "No managed file service accounts." :
      `${rows.length} file ${rows.length === 1 ? "user" : "users"}.`);
  } catch (failure) {
    if (accountReviewRequest !== controller) return;
    if (failure?.status === 401) {
      await recheckRefusedSession("Session expired. Sign in again to check accounts.");
    } else setText("account-review-message", "Account review unavailable.");
  } finally {
    clearTimeout(timer);
    if (accountReviewRequest === controller) {
      accountReviewRequest = null;
      setButtonBusy(button, false);
    }
  }
}

async function loadVolumeSpace({ includeInSupport = true } = {}) {
  if (volumeSpaceRequest || logoutBusy || passwordBusy || byId("dashboard-content").hidden) return;
  clearVolumeSpace();
  const controller = new AbortController();
  volumeSpaceRequest = controller;
  const button = byId("volume-space-load");
  setButtonBusy(button, true);
  setText("volume-space-message", "Checking volume space…");
  workspace?.capacityStatus(null, "Checking storage capacity…");
  const timer = setTimeout(() => controller.abort(), 10000);
  try {
    const { value } = await fetchDocument("/api/v1/nas-services/volume-capacity", { signal: controller.signal });
    if (volumeSpaceRequest !== controller) return;
    const observation = PhantoWDSupportBundle.volumeCapacityObservation(value, Date.now());
    if (!observation) throw new Error("invalid volume space observation");
    const { volumes, summary } = observation;
    const list = byId("volume-space-results");
    list.replaceChildren(...volumes.map(({ volume_id, state, usage, size }) => {
      const row = document.createElement("li");
      row.className = "volume-card";
      row.dataset.state = state;
      const name = document.createElement("strong");
      name.textContent = volume_id;
      const available = `${formatVolumeBytes(BigInt(usage.available_bytes))} available`;
      const label = state === "space_available" ? available : volumeStatusLabels.get(state);
      const status = document.createElement("span");
      status.className = "volume-status";
      status.textContent = label;
      row.append(name);
      if (size) {
        const used = BigInt(size.used_bytes);
        const total = BigInt(size.total_bytes);
        const capacity = document.createElement("p");
        capacity.textContent = `${formatVolumeBytes(used)} used of ${formatVolumeBytes(total)}`;
        const meter = document.createElement("meter");
        meter.className = "capacity-meter";
        meter.max = 100;
        meter.value = Number(used * 1000n / total) / 10;
        meter.setAttribute("aria-label", `Storage used on ${volume_id}`);
        row.append(capacity, meter);
      }
      row.append(status);
      row.setAttribute("title", describeVolumeUsage(usage));
      return row;
    }));
    list.hidden = volumes.length === 0;
    if (volumes.length === 0) {
      setText("volume-space-message", "No admitted data volumes.");
    } else {
      const needsAttention = volumes.length - summary.counts.space_available;
      const checked = volumes.length === 1 ? "1 volume checked" : `${volumes.length} volumes checked`;
      const attention = needsAttention === 1 ? ", 1 needs attention" :
        needsAttention > 1 ? `, ${needsAttention} need attention` : "";
      setText("volume-space-message", `${checked} at ${formatObservedTime(summary.receivedAt)}${attention}.`);
    }
    workspace?.capacityStatus(volumes, "Total and used capacity unavailable");
    if (includeInSupport) volumeSpaceSummary = summary;
  } catch (failure) {
    if (volumeSpaceRequest !== controller) return;
    if (failure?.status === 401) {
      await recheckRefusedSession("Session expired. Sign in again to check volume space.");
    } else if (failure?.capacityReview) {
      const message = "Storage needs review before capacity can be shown.";
      setText("volume-space-message", message);
      workspace?.capacityStatus(null, message);
    } else {
      setText("volume-space-message", "Data volume space unavailable.");
      workspace?.capacityStatus(null);
    }
  } finally {
    clearTimeout(timer);
    if (volumeSpaceRequest === controller) {
      volumeSpaceRequest = null;
      setButtonBusy(button, false);
    }
  }
}

async function loadServiceRuntimeStatus() {
  if (runtimeStatusState.controller || logoutBusy || passwordBusy || byId("dashboard-content").hidden) return;
  clearServiceRuntimeStatus();
  const controller = new AbortController();
  runtimeStatusState.controller = controller;
  const current = () => runtimeStatusState.controller === controller;
  const button = byId("runtime-status-load");
  setButtonBusy(button, true);
  setText("runtime-status-message", "Checking supervisor status…");
  const timeout = setTimeout(() => controller.abort(), 10000);
  try {
    const { value } = await fetchDocument("/api/v1/nas-services/runtime-status", { signal: controller.signal });
    if (!current()) return;
    const observation = PhantoWDSupportBundle.runtimeObservation(value, Date.now());
    if (!observation) throw new Error("invalid runtime status");
    const { services, review_reasons: reasons = {}, update_trial: trial, state_media: media,
      state_media_usage: usage, cooling_gate: cooling } = observation.value;
    const review = [];
    const rows = runtimeStatusServices.map(([id, label]) => {
      if (services[id] === "review_required") review.push(label);
      const row = document.createElement("li");
      row.dataset.status = services[id];
      const reason = runtimeReviewLabels.get(reasons[id]);
      row.textContent = `${label}: ${runtimeStatusLabels.get(services[id])}${reason ? ` (${reason})` : ""}`;
      return row;
    });
    if (trial !== undefined) {
      const attention = updateTrialReviewStates.has(trial);
      if (attention) review.push("firmware update");
      const row = document.createElement("li");
      row.className = attention ? "runtime-context has-attention" : "runtime-context";
      row.textContent = `Firmware update: ${updateTrialLabels.get(trial)}`;
      rows.push(row);
    }
    if (media !== undefined) {
      const attention = ["no_available_blocks", "no_free_inodes", "read_only"].includes(media);
      if (attention) review.push("management state");
      const row = document.createElement("li");
      row.className = attention ? "runtime-context has-attention" : "runtime-context";
      row.textContent = `Management state: ${stateMediaLabels.get(media)}`;
      if (usage) row.textContent += ` · ${describeVolumeUsage(usage)}`;
      rows.push(row);
    }
    if (cooling !== undefined) {
      const attention = cooling === "verification_required" || cooling === "admission_lost";
      if (attention) review.push("cooling");
      const row = document.createElement("li");
      row.className = attention ? "runtime-context has-attention" : "runtime-context";
      row.textContent = `Cooling: ${coolingGateLabels.get(cooling)}`;
      rows.push(row);
    }
    byId("runtime-status-services").replaceChildren(...rows);
    byId("runtime-status-services").hidden = false;
    workspace?.runtimeDetails(rows.some((row) => row.className === "runtime-context"));
    runtimeStatusState.observation = observation;
    workspace?.serviceStatus(services);
    const summary = review.length ? `Review required for ${review.join(", ")}. ` : "";
    setText("runtime-status-message", `${summary}Supervisor status checked at ${formatObservedTime(observation.receivedAt)}.`);
  } catch (failure) {
    if (!current()) return;
    if (failure?.status === 401) {
      await recheckRefusedSession("Session expired. Sign in again to check service status.");
    } else setText("runtime-status-message", "Supervisor status unavailable.");
  } finally {
    clearTimeout(timeout);
    if (current()) {
      runtimeStatusState.controller = null;
      setButtonBusy(button, false);
    }
  }
}

function clearNASPolicySummary() {
  nasSummaryState.generation++;
  nasSummaryState.controller?.abort();
  nasSummaryState.controller = null; nasSummaryState.busy = false;
  for (const id of ["nas-load", "nas-backup"]) byId(id).disabled = false;
  byId("nas-result").hidden = true;
  byId("nas-counts").replaceChildren();
  setText("nas-revision", ""); setText("nas-status", "Not loaded.");
}

function loadNASPolicySummary() { return readNASPolicy(false); }
function exportNASPolicyBackup() { return readNASPolicy(true); }

async function readNASPolicy(backup) {
  if (nasSummaryState.busy) return;
  clearNASPolicySummary();
  const generation = nasSummaryState.generation;
  const controller = new AbortController();
  nasSummaryState.controller = controller; nasSummaryState.busy = true;
  for (const id of ["nas-load", "nas-backup"]) byId(id).disabled = true;
  setText("nas-status", "Reading saved NAS configuration. Previous values were cleared.");
  const timeout = setTimeout(() => controller.abort(), 10000);
  const current = () => generation === nasSummaryState.generation;
  try {
    const packet = await fetchDocument(backup ? "/api/v1/nas-services/backup" : "/api/v1/nas-services/summary", { signal: controller.signal });
    if (!current()) return;
    const reply = packet.value;
    if (backup) {
      const c = reply?.configuration, f = c?.file_services, i = c?.iscsi;
      if (reply?.format !== "phantowd-nas-policy-backup" || reply.schema_version !== 1 || Object.keys(reply).sort().join(",") !== "configuration,format,schema_version" ||
          c?.format !== "phantowd-nas-service-config" || c.schema_version !== 1 || f?.format !== "phantowd-file-service-config" || f.schema_version !== 1 ||
          f.shares?.format !== "phantowd-share-config" || f.shares.schema_version !== 1 || f.nfs?.format !== "phantowd-nfs-policy" || f.nfs.schema_version !== 1 ||
          i?.format !== "phantowd-iscsi-policy" || i.schema_version !== 1 ||
          [[f.shares.volumes, 16], [f.shares.users, 128], [f.shares.shares, 128], [f.nfs.exports, 128], [i.backings, 64], [i.targets, 16]]
            .some(([entries, limit]) => !Array.isArray(entries) || entries.length > limit) ||
          ![c.revision, f.revision, f.shares.revision, f.nfs.revision, f.nfs.volume_revision, i.revision, i.volume_revision].every((r) => Number.isSafeInteger(r) && r > 0 && r === c.revision)) {
        throw new Error("invalid NAS backup");
      }
      // Use original wire bytes: JSON re-encoding rounds valid uint64 LUN sizes.
      const url = URL.createObjectURL(new Blob([packet.bytes], { type: "application/json" }));
      try {
        const link = document.createElement("a"); link.href = url; link.download = "phantowd-nas-services.json";
        document.body.append(link);
        try { link.click(); } finally { link.remove(); }
        setText("nas-status", `Download requested for revision ${c.revision}. Keep this private file safe; it is not a data or credential backup.`);
      } finally { setTimeout(() => URL.revokeObjectURL(url), 0); }
      return;
    }
    if (reply?.schema_version !== 1 || reply.scope !== "stored-desired-nas-policy-summary-only" ||
        !Number.isSafeInteger(reply.revision) || reply.revision < 1 || reply.applied !== false ||
        reply.activation_available !== false || Object.keys(reply).length !== 12 ||
        nasSummaryFields.some(([field, , limit]) => !Number.isSafeInteger(reply[field]) || reply[field] < 0 || reply[field] > limit)) {
      throw new Error("invalid summary");
    }
    const rows = nasSummaryFields.map(([field, label]) => {
      const row = document.createElement("li"); row.textContent = `${label}: ${reply[field]}`; return row;
    });
    byId("nas-counts").replaceChildren(...rows);
    setText("nas-revision", `Revision ${reply.revision}`);
    byId("nas-result").hidden = false;
    setText("nas-status", "Saved definitions loaded. This does not report running services or effective access.");
  } catch (failure) {
    if (!current()) return;
    if (failure?.status === 401) {
      await recheckRefusedSession("Session expired. Sign in again to load NAS configuration.");
    } else setText("nas-status", failure?.policyRecovery ? nasPolicyRecoveryMessage :
      failure?.name === "AbortError" ? "NAS configuration read timed out. No previous values are shown." :
      failure?.status === 404 ? "Unified NAS configuration is not configured. No previous values are shown." :
      "NAS configuration unavailable or invalid. No previous values are shown.");
  } finally {
    clearTimeout(timeout);
    if (current()) {
      nasSummaryState.busy = false; nasSummaryState.controller = null;
      for (const id of ["nas-load", "nas-backup"]) byId(id).disabled = false;
    }
  }
}
const serviceState = { baseline: undefined, candidate: null, attempted: null, busy: false, generation: 0, controller: null };
const policyCopy = (value) => JSON.parse(JSON.stringify(value));

function syncServiceControls() {
  const locked = serviceState.busy || nasRestoreState.attempted !== null;
  byId("service-load").disabled = locked;
  byId("service-prepare").disabled = locked || serviceState.baseline === undefined || serviceState.attempted !== null;
  byId("service-save").disabled = locked || serviceState.candidate === null || serviceState.attempted !== null;
  byId("service-editor").disabled = locked || serviceState.baseline === undefined || serviceState.attempted !== null;
  byId("service-edit-preview").disabled = byId("service-editor").disabled;
  byId("service-backup-controls").disabled = byId("service-editor").disabled;
  byId("service-backup-download").disabled = byId("service-editor").disabled || serviceState.baseline === null;
  byId("service-restore-preview").disabled = byId("service-editor").disabled || byId("service-restore-file").files?.length !== 1;
  syncNASRestoreControls();
  renderServiceFolderConflict();
}

function invalidateServiceDraft() {
  invalidateNASRestore();
  if (serviceState.candidate !== null) setText("service-status", "Draft changed. Preview the change again before saving.");
  serviceState.candidate = null;
  byId("service-review").hidden = true;
  byId("service-diff").replaceChildren();
  setText("service-diff-summary", "");
  byId("service-overlaps").replaceChildren();
  setText("service-overlap-summary", "");
  for (const id of ["service-change", "service-samba", "service-nfs"]) setText(id, "");
  syncServiceControls();
}

function clearServicePolicy() {
  workspace?.shareInventory();
  nasRestoreState.attempted = null; byId("nas-restore-file").value = "";
  setText("nas-restore-status", "Not loaded. An interrupted save may have committed; review saved state before another save.");
  clearNASPolicySummary();
  clearServiceDiagnostics();
  serviceState.generation++;
  serviceState.controller?.abort();
  Object.assign(serviceState, { baseline: undefined, candidate: null, attempted: null, busy: false, controller: null });
  byId("service-restore-file").value = "";
  invalidateServiceDraft();
  byId("service-current").hidden = true;
  renderServiceTargets(null);
  setText("service-summary", ""); setText("service-document", "");
  setText("service-status", "Not loaded. Reload to learn current saved state; an interrupted save may have committed.");
}

function validateServiceDocument(response) {
  const invalid = () => { throw new Error("Saved configuration has an unsupported or inconsistent format. Save is disabled."); };
  if (response?.schema_version !== 1 || response.scope !== "development-stored-file-service-policy-only" ||
      response.applied !== false || response.runtime_validated !== false || response.activation_available !== false ||
      typeof response.initialized !== "boolean") invalid();
  if (!response.initialized) {
    if (response.configuration !== null) invalid();
    return null;
  }
  const c = response.configuration;
  if (!c || c.format !== "phantowd-file-service-config" || c.schema_version !== 1 ||
      !Number.isSafeInteger(c.revision) || c.revision < 1 || c.shares?.revision !== c.revision ||
      c.nfs?.revision !== c.revision || c.nfs?.volume_revision !== c.revision ||
      c.nfs?.format !== "phantowd-nfs-policy" || c.nfs?.schema_version !== 1 ||
      !Array.isArray(c.nfs.exports) || c.nfs.exports.length > 128 || new TextEncoder().encode(JSON.stringify(c)).length > 524800) invalid();
  const parsed = validateSavedPolicy({ schema_version: 1, scope: "stored-desired-share-policy-only", initialized: true,
    runtime_validated: false, activation_available: false, configuration: c.shares });
  const ids = new Set();
  for (const e of c.nfs.exports) {
    if (!e || typeof e.id !== "string" || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(e.id) ||
        ids.has(e.id) || !parsed.volumes.has(e.volume_id) || typeof e.relative_path !== "string" || e.relative_path.length > 512 ||
        !Array.isArray(e.clients) || e.clients.length < 1 || e.clients.length > 64) invalid();
    ids.add(e.id);
    for (const client of e.clients) {
      if (!client || typeof client.network !== "string" || client.network.length > 64 ||
          !["ro", "rw"].includes(client.access) || !["all", "root"].includes(client.squash) ||
          !["sys", "krb5", "krb5i", "krb5p"].includes(client.security) ||
          ![client.anonymous_uid, client.anonymous_gid].every((id) => Number.isInteger(id) && id > 0 && id < 4294967295)) invalid();
    }
  }
  // Display/schema guard only: the server remains the policy validator.
  return c;
}

function eligibleSMBAccount(account) {
  return account.desired_state === "enabled" && account.native_status === "confirmed" && account.samba_status === "enabled";
}

async function readGrantAccounts(signal) {
  let review;
  try {
    review = await fetchJSON("/api/v1/nas-services/account-review", { signal });
  } catch (failure) {
    if (failure?.status === 401 || failure?.name === "AbortError") throw failure;
  }
  if (!validAccountReview(review)) throw new Error("Cannot verify file users. Refresh File access and try again.");
  return review.accounts.filter(eligibleSMBAccount);
}

// Match Registry.BindShares. A login alone cannot establish identity and a
// client-generated reference could identify a different or nonexistent user.
function bindGrantAccount(users, name, accounts) {
  const account = accounts.find((entry) => entry.name === name);
  if (!account) throw new Error("Choose an existing file user with SMB enabled. Check File access for available users.");
  const reference = users.find((entry) => entry.name === name || entry.id === account.id);
  if (reference) {
    if (reference.id !== account.id || reference.name !== name) {
      throw new Error("This user conflicts with a saved account reference. Review the saved folder permissions before continuing.");
    }
    return reference;
  }
  const user = { id: account.id, name };
  users.push(user);
  return user;
}

function buildServiceAddition(baseline, proposal, accounts = []) {
  const next = (baseline?.revision ?? 0) + 1;
  if (!Number.isSafeInteger(next)) throw new Error("Revision exceeds browser precision. Save is disabled.");
  const c = baseline === null ? {
    format: "phantowd-file-service-config", schema_version: 1, revision: next,
    shares: { format: "phantowd-share-config", schema_version: 1, revision: next, volumes: [], users: [], shares: [] },
    nfs: { format: "phantowd-nfs-policy", schema_version: 1, revision: next, volume_revision: next, exports: [] },
  } : policyCopy(baseline);
  const p = policyCopy(proposal);
  const unique = (items, prefix) => {
    for (let i = 1; i <= 129; i++) if (!items.some((item) => item.id === `${prefix}-${i}`)) return `${prefix}-${i}`;
    throw new Error("No identifier available.");
  };
  let volume = c.shares.volumes.find((v) => v.filesystem_uuid === p.shares.volumes[0].filesystem_uuid);
  if (!volume) { volume = { ...p.shares.volumes[0], id: unique(c.shares.volumes, "volume") }; c.shares.volumes.push(volume); }
  const share = p.shares.shares[0];
  if (share) {
    if (c.shares.shares.some((item) => item.name.toLowerCase() === share.name.toLowerCase())) {
      throw new Error("A share with this name already exists. This action only adds; it never replaces existing shares.");
    }
    share.volume_id = volume.id;
    const conflict = serviceFolderConflict(c, share, false);
    if (conflict) throw new Error(conflict);
    const user = bindGrantAccount(c.shares.users, p.shares.users[0].name, accounts);
    share.id = unique(c.shares.shares, "share"); share.grants[0].user_id = user.id;
    c.shares.shares.push(share);
  }
  for (const e of p.nfs.exports) {
    if (c.nfs.exports.some((existing) => existing.id === e.id)) throw new Error("This NFS export UUID already exists. Choose a distinct export identity.");
    e.volume_id = volume.id;
    const conflict = serviceFolderConflict(c, e, true);
    if (conflict) throw new Error(conflict);
    c.nfs.exports.push(e);
  }
  c.revision = c.shares.revision = c.nfs.revision = c.nfs.volume_revision = next;
  if (new TextEncoder().encode(JSON.stringify(c)).length > 524800) throw new Error("Combined configuration exceeds the request limit.");
  return c;
}

// Compare all fields, ignoring object-key order but not array order. Never use
// revision alone as evidence that this client's specific change was committed.
function sameServiceDocument(a, b) {
  const canonical = (value) => Array.isArray(value) ? value.map(canonical) :
    value !== null && typeof value === "object" ? Object.fromEntries(Object.keys(value).sort().map((key) => [key, canonical(value[key])])) : value;
  return JSON.stringify(canonical(a)) === JSON.stringify(canonical(b));
}

// Display-only semantic comparison of validated desired policy. This is not
// effective access, an authorization decision or proof of a running service.
function checkedServiceReviewDocument(c) {
  return validateServiceDocument({ schema_version: 1,
    scope: "development-stored-file-service-policy-only", initialized: c !== null,
    configuration: c, applied: false, runtime_validated: false, activation_available: false });
}

function describeServiceChanges(before, after) {
  checkedServiceReviewDocument(before);
  if (checkedServiceReviewDocument(after) === null) throw new Error("A complete desired candidate is required for review.");
  const entries = (c) => {
    const result = new Map();
    if (c === null) return result;
    const put = (kind, parts, value) => {
      const key = JSON.stringify([kind, ...parts]);
      if (result.has(key)) throw new Error("Ambiguous desired entries. Review is unavailable.");
      result.set(key, { kind, object: parts.join(" / "), value });
    };
    const access = (value) => value === "ro" ? "Read only" : "Read and write";
    const users = new Map(c.shares.users.map((u) => [u.id, u.name]));
    for (const v of c.shares.volumes) put("Volume reference", [v.id], `Expected filesystem UUID: ${v.filesystem_uuid}`);
    for (const u of c.shares.users) put("User reference", [u.id], `Username: ${u.name} (not provisioned by this policy)`);
    for (const s of c.shares.shares) {
      put("SMB definition", [s.id], `Name: ${s.name}\nVolume reference: ${s.volume_id}\nRelative folder: ${s.relative_path}`);
      for (const g of s.grants) put("SMB grant", [s.id, g.user_id], `${users.get(g.user_id)}: ${access(g.access)}`);
    }
    const security = { sys: "AUTH_SYS (trusted network only)", krb5: "Kerberos authentication",
      krb5i: "Kerberos integrity", krb5p: "Kerberos privacy" };
    for (const e of c.nfs.exports) {
      put("NFS definition", [e.id], `Volume reference: ${e.volume_id}\nRelative folder: ${e.relative_path}`);
      for (const client of e.clients) put("NFS client", [e.id, client.network],
        `${access(client.access)}\nMap ${client.squash === "all" ? "all users" : "root only"} to ${client.anonymous_uid}:${client.anonymous_gid}\nSecurity: ${security[client.security]}`);
    }
    return result;
  };
  const oldEntries = entries(before), newEntries = entries(after), rows = [];
  for (const key of [...new Set([...oldEntries.keys(), ...newEntries.keys()])].sort()) {
    const old = oldEntries.get(key), next = newEntries.get(key);
    if (old?.value === next?.value) continue;
    if (rows.length === 512) throw new Error("More than 512 desired entries changed. Complete review is unavailable; reduce the change before saving.");
    rows.push({ kind: (next ?? old).kind, object: (next ?? old).object,
      before: old?.value ?? "Not defined", after: next?.value ?? "Not defined" });
  }
  return rows;
}

function renderServiceChanges(rows, target = "service-diff", summary = "service-diff-summary") {
  const nodes = rows.map((change) => {
    const row = document.createElement("tr");
    const label = document.createElement("th");
    label.setAttribute("scope", "row");
    label.textContent = `${change.kind}: ${change.object}`;
    const before = document.createElement("td"), after = document.createElement("td");
    before.textContent = change.before; after.textContent = change.after;
    row.append(label, before, after);
    return row;
  });
  byId(target).replaceChildren(...nodes);
  setText(summary, `${rows.length} changed desired ${rows.length === 1 ? "entry" : "entries"}. This is not effective access or running-service state. Unchanged entries are omitted; no files or credentials are changed.`);
}

function serviceFolderRelationship(share, exported) {
  if (!share || !exported || share.volume_id !== exported.volume_id) return null;
  const a = share.relative_path, b = exported.relative_path;
  if (a === b) return "Same configured folder";
  if (a === "." || b.startsWith(`${a}/`)) return "SMB folder contains NFS folder";
  if (b === "." || a.startsWith(`${b}/`)) return "NFS folder contains SMB folder";
  return null;
}

function serviceFolderConflict(c, folder, nfs) {
  const other = nfs
    ? c.shares.shares.find((share) => serviceFolderRelationship(share, folder))
    : c.nfs.exports.find((exported) => serviceFolderRelationship(folder, exported));
  if (!other) return "";
  const where = other.relative_path === "." ? "at the volume root" : `at “${other.relative_path}”`;
  const saved = nfs ? `SMB share “${other.name}”` : "NFS export";
  return `This folder overlaps the saved ${saved} ${where}. Choose a separate folder for ${nfs ? "NFS" : "SMB"}.`;
}

function renderServiceFolderConflict() {
  const baseline = serviceState.attempted === null && nasRestoreState.attempted === null ? serviceState.baseline : null;
  const path = byId("policy-path").value;
  let message = "";
  if (baseline && (path === "." || (path && !path.split("/").some((part) => !part || part === "." || part === "..")))) {
    const uuid = byId("policy-uuid").value;
    const volume = baseline.shares.volumes.find((item) => item.filesystem_uuid === uuid);
    if (volume) {
      const folder = { volume_id: volume.id, relative_path: path };
      message = serviceFolderConflict(baseline, folder, byId("policy-nfs-enabled").value === "on");
    }
  }
  const warning = byId("policy-folder-conflict");
  if (warning.textContent !== message) warning.textContent = message;
  warning.hidden = message === "";
}

// Compare server-validated canonical paths for the draft review. Deliberately
// do not normalize case/Unicode or resolve filesystem aliases in the browser.
function describeServiceOverlaps(before, after) {
  checkedServiceReviewDocument(before);
  if (checkedServiceReviewDocument(after) === null) throw new Error("A complete desired candidate is required for review.");
  const entries = (c) => {
    const shares = new Map(), exports = new Map(), volumes = new Map();
    if (c !== null) {
      for (const volume of c.shares.volumes) volumes.set(volume.id, volume.filesystem_uuid);
      for (const [items, result] of [[c.shares.shares, shares], [c.nfs.exports, exports]]) {
        for (const item of items) {
          if (item.relative_path !== "." && item.relative_path.split("/").some((part) => part === "" || part === "." || part === "..")) {
            throw new Error("Noncanonical desired folder. Cross-protocol review is unavailable.");
          }
          result.set(item.id, item);
        }
      }
    }
    return { shares, exports, volumes };
  };
  const old = entries(before), next = entries(after);
  const detail = (share, exported, relationship) => relationship === null ? "No folder conflict" :
    `Volume reference: ${share.volume_id}\nSMB name: ${share.name}\nSMB folder: ${share.relative_path}\nNFS folder: ${exported.relative_path}\n${relationship}`;
  const result = { baseline_count: 0, candidate_count: 0, pair_count: 0, omitted_count: 0, introduces_overlap: false, rows: [] };
  // At most 256x256 comparisons across two bounded documents; retain only64
  // detail records, not a potentially large intermediate pair map or DOM.
  const shares = [...new Set([...old.shares.keys(), ...next.shares.keys()])].sort();
  const exports = [...new Set([...old.exports.keys(), ...next.exports.keys()])].sort();
  for (const shareID of shares) {
    for (const exportID of exports) {
      const oldShare = old.shares.get(shareID), oldExport = old.exports.get(exportID);
      const nextShare = next.shares.get(shareID), nextExport = next.exports.get(exportID);
      const previous = serviceFolderRelationship(oldShare, oldExport), candidate = serviceFolderRelationship(nextShare, nextExport);
      if (previous !== null) result.baseline_count++;
      if (candidate !== null) {
        result.candidate_count++;
        if (previous === null || old.volumes.get(oldShare.volume_id) !== next.volumes.get(nextShare.volume_id) ||
            oldShare.relative_path !== nextShare.relative_path || oldExport.relative_path !== nextExport.relative_path) {
          result.introduces_overlap = true;
        }
      }
      if (previous === null && candidate === null) continue;
      result.pair_count++;
      if (result.rows.length === 64) { result.omitted_count++; continue; }
      result.rows.push({ object: `SMB ${shareID} / NFS ${exportID}`,
        before: detail(oldShare, oldExport, previous), after: detail(nextShare, nextExport, candidate) });
    }
  }
  return result;
}

function renderServiceOverlaps(review) {
  const nodes = review.rows.map((pair) => {
    const row = document.createElement("tr"), label = document.createElement("th");
    label.setAttribute("scope", "row"); label.textContent = pair.object;
    const before = document.createElement("td"), after = document.createElement("td");
    before.textContent = pair.before; after.textContent = pair.after;
    row.append(label, before, after); return row;
  });
  byId("service-overlaps").replaceChildren(...nodes);
  setText("service-overlap-summary", `Configured folder overlaps: ${review.baseline_count} before, ${review.candidate_count} after. Showing ${review.rows.length} of ${review.pair_count} pairs; ${review.omitted_count} omitted. Filesystem aliases can affect access.`);
}

// Each operation edits one explicitly identified object/rule. References are
// retained even when unused: removing policy is not account/volume deletion.
function buildServiceEdit(baseline, action, target, values, accounts = []) {
  if (baseline === undefined) throw new Error("Load current configuration first.");
  const c = baseline === null ? {
    format: "phantowd-file-service-config", schema_version: 1, revision: 0,
    shares: { format: "phantowd-share-config", schema_version: 1, revision: 0, volumes: [], users: [], shares: [] },
    nfs: { format: "phantowd-nfs-policy", schema_version: 1, revision: 0, volume_revision: 0, exports: [] },
  } : policyCopy(baseline);
  const next = c.revision + 1;
  if (!Number.isSafeInteger(next)) throw new Error("Revision exceeds browser precision.");
  const unique = (items, prefix) => {
    for (let i = 1; i <= 129; i++) if (!items.some((item) => item.id === `${prefix}-${i}`)) return `${prefix}-${i}`;
    throw new Error("No identifier available.");
  };
  const volume = () => {
    let v = c.shares.volumes.find((v) => v.filesystem_uuid === values.uuid);
    if (!v) { v = { id: unique(c.shares.volumes, "volume"), filesystem_uuid: values.uuid }; c.shares.volumes.push(v); }
    return v.id;
  };
  const client = () => {
    const number = (key) => {
      if (!/^[1-9][0-9]*$/.test(values[key]) || Number(values[key]) >= 4294967295) throw new Error("Anonymous IDs must be whole numbers from 1 to 4294967294.");
      return Number(values[key]);
    };
    return { network: values.network, access: values["nfs-access"], squash: values.squash,
      anonymous_uid: number("uid"), anonymous_gid: number("gid"), security: values.security };
  };
  let summary;
  if (action === "nfs-add") {
    if (c.nfs.exports.some((e) => e.id === values["export-id"])) throw new Error("NFS export UUID already exists.");
    c.nfs.exports.push({ id: values["export-id"], volume_id: volume(), relative_path: values.path, clients: [client()] });
    summary = `Add independent NFS export ${values["export-id"]} at ${values.path}; SMB is unchanged.`;
  } else if (action.startsWith("smb-") && target.startsWith("smb:")) {
    const s = c.shares.shares.find((s) => s.id === target.slice(4));
    if (!s) throw new Error("Selected SMB share is no longer in the loaded revision.");
    if (action === "smb-properties") {
      if (c.shares.shares.some((other) => other.id !== s.id && other.name.toLowerCase() === values.name.toLowerCase())) throw new Error("Share name already exists.");
      summary = `Change SMB ${s.name}: name to ${values.name}, folder to ${values.path}, filesystem to ${values.uuid}. Retain all ${s.grants.length} grants; NFS paths and rules are unchanged.`;
      s.name = values.name; s.relative_path = values.path; s.volume_id = volume();
    } else if (action === "smb-remove") {
      c.shares.shares = c.shares.shares.filter((other) => other.id !== s.id);
      summary = `Remove only SMB share ${s.name} (${s.id}). All NFS exports and data remain unchanged; this does not revoke NFS access.`;
    } else if (action === "smb-grant-upsert" || action === "smb-grant-remove") {
      const user = action === "smb-grant-upsert" ? bindGrantAccount(c.shares.users, values.user, accounts) :
        c.shares.users.find((u) => u.name === values.user);
      const existing = user && s.grants.find((g) => g.user_id === user.id);
      if (action === "smb-grant-remove") {
        if (!existing) throw new Error("That user has no grant on the selected share.");
        if (s.grants.length === 1) throw new Error("Cannot remove the last grant. Remove the share definition explicitly instead.");
        s.grants = s.grants.filter((g) => g.user_id !== user.id);
        summary = `Remove ${values.user}'s SMB grant on ${s.name}. Other grants, users and NFS access are retained.`;
      } else {
        if (existing) existing.access = values["smb-access"];
        else s.grants.push({ user_id: user.id, access: values["smb-access"] });
        summary = `Set ${values.user}'s grant on ${s.name} to ${values["smb-access"]}. All other grants are retained; no account is provisioned and NFS is unchanged.`;
      }
    } else throw new Error("Unsupported SMB operation.");
  } else if (action.startsWith("nfs-") && target.startsWith("nfs:")) {
    const e = c.nfs.exports.find((e) => e.id === target.slice(4));
    if (!e) throw new Error("Selected NFS export is no longer in the loaded revision.");
    if (action === "nfs-properties") {
      throw new Error("To change an NFS export's source, create a new export. Client rules can still be edited.");
    } else if (action === "nfs-remove") {
      c.nfs.exports = c.nfs.exports.filter((other) => other.id !== e.id);
      summary = `Remove only NFS export ${e.id}. SMB definitions, volumes and files are retained.`;
    } else if (action === "nfs-client-upsert" || action === "nfs-client-remove") {
      const index = e.clients.findIndex((rule) => rule.network === values.network);
      if (action === "nfs-client-remove") {
        if (index < 0) throw new Error("That exact CIDR has no rule on this export.");
        if (e.clients.length === 1) throw new Error("Cannot remove the last client rule. Remove the export explicitly instead.");
        e.clients.splice(index, 1);
        summary = `Remove only client ${values.network} from NFS export ${e.id}. Other clients and SMB grants are retained.`;
      } else {
        if (index < 0) e.clients.push(client()); else e.clients[index] = client();
        summary = `Set NFS client ${values.network} on export ${e.id} to ${values["nfs-access"]}, squash=${values.squash}, anonymous=${values.uid}:${values.gid}, security=${values.security}. Other clients and SMB grants are retained.`;
      }
    } else throw new Error("Unsupported NFS operation.");
  } else throw new Error("Choose the matching saved SMB share or NFS export for this operation.");
  // Refuse accidental empty transactions. Revisions are compared before advance.
  if (baseline !== null && sameServiceDocument(c, baseline)) throw new Error("No policy change to save.");
  c.revision = c.shares.revision = c.nfs.revision = c.nfs.volume_revision = next;
  if (new TextEncoder().encode(JSON.stringify(c)).length > 524800) throw new Error("Combined configuration exceeds the request limit.");
  return { configuration: c, summary };
}

function serviceOptions(id, prompt, entries) {
  const option = (value, label) => { const node = document.createElement("option"); node.value = value; node.textContent = label; return node; };
  byId(id).replaceChildren(option("", prompt), ...entries.map(([value, label]) => option(value, label)));
  byId(id).value = "";
}

function renderServiceTargets(c) {
  serviceOptions("service-target", "Choose a saved item", c === null ? [] : [
    ...c.shares.shares.map((s) => [`smb:${s.id}`, `SMB: ${s.name} (${s.id})`]),
    ...c.nfs.exports.map((e) => [`nfs:${e.id}`, `NFS: ${e.relative_path} (${e.id})`]),
  ]);
  serviceOptions("service-member", "Choose an existing access rule", []);
}

function selectServiceTarget() {
  invalidatePolicyPreview();
  const c = serviceState.baseline, target = byId("service-target").value;
  serviceOptions("service-member", "Choose an existing access rule", []);
  if (!c) return;
  const smb = target.startsWith("smb:");
  const item = (smb ? c.shares.shares : c.nfs.exports).find((item) => item.id === target.slice(4));
  if (!item) return;
  byId("policy-uuid").value = c.shares.volumes.find((v) => v.id === item.volume_id).filesystem_uuid;
  workspace?.useRegisteredVolume();
  byId("policy-path").value = item.relative_path;
  byId("service-action").value = smb ? "smb-properties" : "nfs-client-upsert";
  byId("policy-nfs-enabled").value = smb ? "off" : "on";
  if (smb) {
    byId("policy-name").value = item.name;
    byId("policy-user").value = "";
    serviceOptions("service-member", "Choose a user grant", item.grants.map((g) => [g.user_id, `${c.shares.users.find((u) => u.id === g.user_id).name}: ${g.access}`]));
  } else {
    byId("policy-export-id").value = item.id;
    byId("policy-network").value = "";
    serviceOptions("service-member", "Choose a client rule", item.clients.map((rule) => [rule.network, `${rule.network}: ${rule.access}`]));
  }
  syncPolicyNFS();
  setText("service-status", "Saved fields copied into the form. Select an operation and preview the complete change; nothing was saved.");
}

function selectServiceMember() {
  invalidatePolicyPreview();
  const c = serviceState.baseline, target = byId("service-target").value, member = byId("service-member").value;
  if (!c) return;
  if (target.startsWith("smb:")) {
    const s = c.shares.shares.find((s) => s.id === target.slice(4));
    const grant = s?.grants.find((g) => g.user_id === member);
    if (!grant) return;
    byId("policy-user").value = c.shares.users.find((u) => u.id === member).name;
    byId("policy-smb-access").value = grant.access;
  } else {
    const e = c.nfs.exports.find((e) => e.id === target.slice(4));
    const rule = e?.clients.find((rule) => rule.network === member);
    if (!rule) return;
    for (const [field, value] of Object.entries({ network: rule.network, "nfs-access": rule.access, squash: rule.squash,
      uid: rule.anonymous_uid, gid: rule.anonymous_gid, security: rule.security })) byId(`policy-${field}`).value = String(value);
  }
}

async function prepareServiceEdit() {
  return previewServiceChange(async (signal) => {
    const action = byId("service-action").value;
    const target = byId("service-target").value;
    const values = Object.fromEntries(policyFields.map((field) => [field, byId(`policy-${field}`).value]));
    return buildServiceEdit(serviceState.baseline, action, target, values,
      action === "smb-grant-upsert" ? await readGrantAccounts(signal) : []);
  });
}

function selectServiceAction() {
  invalidatePolicyPreview();
  byId("policy-nfs-enabled").value = byId("service-action").value.startsWith("nfs-") ? "on" : "off";
  syncPolicyNFS();
}

function showServiceBaseline(c) {
  workspace?.shareInventory(c);
  byId("service-current").hidden = false;
  setText("service-summary", c === null ? "Storage available, but no configuration initialized." :
    `Saved revision ${c.revision}: ${c.shares.shares.length} SMB share(s), ${c.nfs.exports.length} NFS export(s). Desired state only.`);
  setText("service-document", c === null ? "No saved document." : JSON.stringify(c, null, 2));
  renderServiceTargets(c);
}

async function serviceOperation(action, nasRestore = false, errorTarget = "service-status") {
  if (serviceState.busy || (!nasRestore && nasRestoreState.attempted !== null)) return;
  serviceState.busy = true;
  const generation = ++serviceState.generation;
  const controller = new AbortController(); serviceState.controller = controller;
  const timeout = setTimeout(() => controller.abort(), 10000);
  syncServiceControls();
  const current = () => generation === serviceState.generation;
  const live = () => {
    if (!current()) return false;
    if (controller.signal.aborted) { const failure = new Error("Request timed out."); failure.name = "AbortError"; throw failure; }
    return true;
  };
  const request = (path, options = {}) => dashboardRequest(path, options.method, controller.signal, async () => {
    let response;
    try { response = await fetch(path, { credentials: "same-origin", cache: "no-store", ...options, signal: controller.signal }); }
    catch (failure) {
      if (failure?.name === "AbortError") throw failure;
      throw new Error("Configuration service could not be reached.");
    }
    if (!live()) throw new Error("superseded");
    if (!response.ok) {
      const failure = new Error(response.status === 401 ? "Session expired. Sign in again." : response.status === 409 ?
        "The saved revision changed. Reload and review before another save." : response.status === 422 ?
        "Policy rejected. Check paths, identities, grants, client networks and existing overlaps." : response.status === 403 ?
        "Session security check failed. Reload and sign in again." : "Configuration service unavailable, disabled or busy. Reload when available.");
      failure.status = response.status;
      const problem = await nasPolicyProblemResponse(path, response, controller.signal);
      failure.policyRecovery = problem === "nas_configuration_reconciliation_required";
      if (options.method === "PUT" && nasPolicyMediaProblems.has(problem)) {
        failure.policyMediaRefusal = problem;
      }
      throw failure;
    }
    let body;
    try {
      const parse = path === nasConfigurationPath && options.method === "GET" ? parseNASRestoreJSON : JSON.parse;
      body = path.startsWith("/api/v1/nas-services/") ?
        (await readBoundedJSON(response, 2 * 1024 * 1024, controller.signal, 65536, parse)).value : await response.json();
    }
    catch (failure) {
      if (failure?.name === "AbortError") throw failure;
      throw new Error("Configuration service returned an unreadable response.");
    }
    if (!live()) throw new Error("superseded");
    return body;
  });
  const session = async () => {
    const s = await request("/api/v1/auth/session", { method: "GET", headers: { Accept: "application/json" } });
    if (typeof s.csrf_token !== "string" || !s.csrf_token) throw new Error("Session token unavailable.");
    return { Accept: "application/json", "Content-Type": "application/json", "X-PhantoWD-CSRF": s.csrf_token };
  };
  try { await action(request, session, live, controller.signal); }
  catch (failure) {
    if (!current()) return;
    invalidateServiceDraft();
    if (failure?.status === 401) {
      await recheckRefusedSession("Session expired. Reload saved state after signing in. A pending save may have committed.");
    } else if (failure?.policyRecovery) {
      clearNASPolicySummary();
      const attempted = nasRestore ? nasRestoreState.attempted : serviceState.attempted;
      const save = attempted !== null ? "Save outcome is unconfirmed. " : "";
      setText(nasRestore ? "nas-restore-status" : errorTarget, save + nasPolicyRecoveryMessage);
    } else if (failure?.policyMediaRefusal) {
      const problem = nasPolicyMediaProblems.get(failure.policyMediaRefusal);
      setText(nasRestore ? "nas-restore-status" : errorTarget,
        `Save refused because the management state volume ${problem}. Check the volume at the root console, then reload saved configuration before trying again.`);
    } else if (nasRestore) {
      setText("nas-restore-status", nasRestoreState.attempted !== null ? "Save is not confirmed and may have committed. Reconcile saved configuration before another save; no automatic retry." :
        failure?.name === "AbortError" ? "Restore request timed out. No save was sent." : failure instanceof Error ? failure.message : "Restore request failed.");
    } else {
      setText(errorTarget, serviceState.attempted !== null ? failure?.status === 409 ?
        "Revision conflict: this save was refused. Use Load / reconcile, review current state and prepare again; no automatic retry will occur." :
        "Save is not confirmed. It may have committed. Use Load / reconcile; no automatic retry will occur." :
        failure?.name === "AbortError" ? "Request timed out. No save was sent." : failure instanceof Error ? failure.message : "Configuration request failed.");
    }
  } finally {
    clearTimeout(timeout);
    if (current()) { serviceState.busy = false; serviceState.controller = null; syncServiceControls(); }
  }
}

async function loadServicePolicy() {
  return serviceOperation(async (request) => {
    serviceState.baseline = undefined; invalidateServiceDraft();
    workspace?.shareInventory();
    renderServiceTargets(null);
    byId("service-current").hidden = true; setText("service-document", ""); setText("service-summary", "");
    setText("service-status", "Reading saved state. Previous values were cleared.");
    const c = validateServiceDocument(await request(servicePath, { method: "GET", headers: { Accept: "application/json" } }));
    const pending = serviceState.attempted;
    serviceState.baseline = c; serviceState.attempted = null;
    showServiceBaseline(c);
    setText("service-status", pending !== null ? sameServiceDocument(pending, c) ?
      "The complete attempted configuration is now confirmed saved. No services were activated." :
      "Current saved state differs from the attempted change. It was not retried; review the current state and prepare a new addition if still wanted." :
      c === null ? "No folder configuration has been saved yet." :
      c.shares.shares.length + c.nfs.exports.length === 0 ? "No folders are configured." :
      "Saved folder definitions. Check Service status for running services.");
  });
}

function loadServicePolicyIfNeeded() {
  if (serviceState.baseline === undefined && serviceState.attempted === null) void loadServicePolicy();
}

async function prepareServiceAddition() {
  return previewServiceChange(async (signal) => {
    const proposal = buildPolicyProposal();
    const c = buildServiceAddition(serviceState.baseline, proposal,
      proposal.shares.shares.length ? await readGrantAccounts(signal) : []);
    if (proposal.nfs.exports.length) {
      return { configuration: c, summary: `Add NFS export at ${proposal.nfs.exports[0].relative_path}.` };
    }
    const addition = c.shares.shares[c.shares.shares.length - 1];
    return { configuration: c, summary: `Add ${addition.name} at ${addition.relative_path}; preserve ${c.shares.shares.length - 1} existing SMB share(s).` };
  });
}

async function previewServiceChange(build) {
  if (serviceState.baseline === undefined || serviceState.attempted !== null) return;
  return serviceOperation(async (request, session, live, signal) => {
    invalidateServiceDraft();
    setText("service-status", "Validating the complete resulting configuration. No save has been sent.");
    const draftGeneration = policyGeneration;
    const { configuration: c, summary } = await build(signal);
    if (!live()) return;
    if (draftGeneration !== policyGeneration) { setText("service-status", "Form changed. Preview again before saving."); return; }
    const headers = await session();
    if (draftGeneration !== policyGeneration) { setText("service-status", "Form changed. Preview again before saving."); return; }
    const preview = await request("/api/v1/file-services/preview", { method: "POST", headers, body: JSON.stringify({ shares: c.shares, nfs: c.nfs }) });
    if (draftGeneration !== policyGeneration) { setText("service-status", "Form changed. Preview again before saving."); return; }
    validatePolicyPreview(preview);
    showServiceCandidate(c, preview, summary);
  });
}

function showServiceCandidate(c, preview, summary) {
  checkedServiceReviewDocument(c);
  validatePolicyPreview(preview);
  const changes = describeServiceChanges(serviceState.baseline, c);
  const overlaps = describeServiceOverlaps(serviceState.baseline, c);
  renderServiceChanges(changes);
  renderServiceOverlaps(overlaps);
  serviceState.candidate = overlaps.introduces_overlap ? null : c;
  setText("service-change", overlaps.introduces_overlap ? summary :
    `${summary} Save revision ${c.revision}, including ${c.shares.shares.length} SMB share(s) and ${c.nfs.exports.length} NFS export(s). No service activation or file deletion.`);
  setText("service-samba", preview.samba.samba_share_sections || "No SMB sections.");
  setText("service-nfs", preview.nfs.exports_table || "No NFS exports.");
  byId("service-review").hidden = false;
  setText("service-status", overlaps.introduces_overlap ?
    "Choose separate folders for SMB and NFS. Their folders cannot be the same or contain each other." :
    "Complete policy preview passed. Review the result, then save explicitly. No service will be activated.");
}

async function exportServiceBackup() {
  if (!serviceState.baseline || serviceState.attempted !== null) return;
  return serviceOperation(async (request, _session, current) => {
    const baseline = serviceState.baseline;
    const backup = await request("/api/v1/file-services/backup", { method: "GET", headers: { Accept: "application/json" } });
    if (!current()) return;
    if (!backup || Object.keys(backup).sort().join(",") !== "configuration,format,schema_version" ||
        backup.format !== "phantowd-file-service-backup" || backup.schema_version !== 1 ||
        !sameServiceDocument(checkedServiceReviewDocument(backup.configuration), baseline)) {
      throw new Error("Saved configuration changed or the backup is unsupported. Reload before exporting.");
    }
    const text = JSON.stringify(backup);
    if (new TextEncoder().encode(text).length > 525056) throw new Error("Backup exceeds the file limit.");
    const url = URL.createObjectURL(new Blob([text], { type: "application/json" }));
    try {
      const link = document.createElement("a");
      link.href = url; link.download = "phantowd-file-services.json";
      document.body.append(link);
      try { link.click(); } finally { link.remove(); }
      setText("service-status", `Download requested for saved revision ${baseline.revision}. Keep this private policy file safe; it is not a data or credential backup.`);
    } finally {
      // Defer release until the browser has consumed the activated download.
      setTimeout(() => URL.revokeObjectURL(url), 0);
    }
  });
}

async function previewServiceRestore() {
  if (serviceState.baseline === undefined || serviceState.attempted !== null) return;
  return serviceOperation(async (request, session, current, signal) => {
    invalidateServiceDraft();
    const file = byId("service-restore-file").files?.[0];
    if (byId("service-restore-file").files?.length !== 1 || !file || !Number.isSafeInteger(file.size) || file.size < 1 || file.size > 525056) {
      throw new Error("Choose one nonempty JSON configuration backup of at most 525056 bytes.");
    }
    const generation = policyGeneration;
    const expected = serviceState.baseline?.revision ?? 0;
    if (!Number.isSafeInteger(expected + 1)) throw new Error("Revision exceeds browser precision. Restore is disabled.");
    setText("service-status", "Validating the original backup file. No save has been sent.");
    const bytes = await readServiceBackupFile(file, signal);
    const unchanged = () => current() && generation === policyGeneration && byId("service-restore-file").files?.[0] === file;
    if (!unchanged()) return;
    if (bytes.byteLength !== file.size || bytes.byteLength > 525056) throw new Error("Backup exceeds the file limit or changed during reading.");
    // Fatal UTF-8 and retained BOM: File.text() would silently replace invalid
    // bytes, while a default TextDecoder would remove a leading BOM.
    let text;
    try { text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes); }
    catch { throw new Error("Backup must be valid UTF-8 JSON. Nothing was saved."); }
    const headers = await session();
    if (!unchanged()) return;
    // Send original text, not JSON.parse/stringify: duplicate keys must reach
    // the server's strict bounded decoder unchanged.
    headers["X-PhantoWD-Expected-Revision"] = String(expected);
    const reply = await request("/api/v1/file-services/restore-preview", { method: "POST", headers, body: text });
    if (!unchanged()) return;
    if (reply?.schema_version !== 1 || reply.scope !== "file-service-restore-preview-only" ||
        reply.expected_revision !== expected || reply.configuration?.revision !== expected + 1 ||
        reply.saved !== false || reply.applied !== false || reply.runtime_validated !== false || reply.activation_available !== false) {
      throw new Error("Unverified restore preview. Nothing was saved.");
    }
    showServiceCandidate(reply.configuration, reply.preview,
      "Replace the complete desired SMB/NFS policy with the backup. Definitions and grants absent from the backup will be removed from desired configuration only.");
  });
}

// Cancellation retires this observation and releases the UI gate; it does not
// promise that the browser's underlying file read has physically stopped.
function readServiceBackupFile(file, signal) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const finish = (failure, bytes) => {
      if (settled) return;
      settled = true;
      signal.removeEventListener("abort", abort);
      if (failure) reject(failure); else resolve(bytes);
    };
    const abort = () => { const failure = new Error("Backup read cancelled."); failure.name = "AbortError"; finish(failure); };
    signal.addEventListener("abort", abort, { once: true });
    if (signal.aborted) { abort(); return; }
    Promise.resolve().then(() => file.arrayBuffer()).then((bytes) => finish(null, bytes), () => finish(new Error("Backup could not be read. Nothing was saved.")));
  });
}

async function saveServiceChange() {
  if (serviceState.candidate === null || serviceState.attempted !== null) return;
  return serviceOperation(async (request, session) => {
    const c = serviceState.candidate;
    const headers = await session();
    if (serviceState.candidate !== c) { setText("service-status", "Form changed. Preview again before saving."); return; }
    // Once PUT begins any failure may hide a completed commit. Block further
    // saves until an explicit GET reconciles the entire document.
    serviceState.attempted = c; invalidateServiceDraft();
    setText("service-status", "Saving the reviewed revision. A timeout will require reconciliation, not retry.");
    const reply = await request(servicePath, { method: "PUT", headers, body: JSON.stringify(c) });
    if (reply?.schema_version !== 1 || reply.scope !== "development-stored-file-service-policy-only" || reply.revision !== c.revision ||
        reply.saved !== true || reply.applied !== false || reply.runtime_validated !== false || reply.activation_available !== false) {
      throw new Error("Unverified save response.");
    }
    serviceState.baseline = c; serviceState.attempted = null;
    showServiceBaseline(c);
    setText("service-status", `Revision ${c.revision} confirmed saved. No services were activated; runtime access remains unverified.`);
  });
}

// Complete-policy restoration shares the existing operation gate, never the old
// SMB/NFS attempted document. Candidate bytes are never parsed and re-encoded for PUT.
const nasRestoreState = { candidate: null, attempted: null };
const nasConfigurationPath = "/api/v1/nas-services/configuration";
function invalidateNASRestore() {
  nasRestoreState.candidate = null;
  byId("nas-restore-review").hidden = true; byId("nas-restore-diff").replaceChildren();
}
function syncNASRestoreControls() {
  const locked = serviceState.busy || serviceState.attempted !== null;
  const file = byId("nas-restore-file"), preview = byId("nas-restore-preview");
  const reconcile = nasRestoreState.attempted !== null;
  file.disabled = locked || reconcile;
  const previewUnavailable = serviceState.attempted !== null || (!reconcile && file.files?.length !== 1);
  if (previewUnavailable && !file.disabled && document.activeElement === preview) file.focus();
  preview.disabled = previewUnavailable;
  setButtonBusy(preview, serviceState.busy && !previewUnavailable);
  preview.textContent = reconcile ? "Reconcile saved configuration" : "Review complete backup";
  byId("nas-restore-save").disabled = locked || nasRestoreState.attempted !== null || nasRestoreState.candidate === null;
  byId("iscsi-load").disabled = locked || nasRestoreState.attempted !== null || iscsiPreviewState.operation !== null;
  byId("iscsi-review-save").disabled = locked || nasRestoreState.attempted !== null || iscsiPreviewState.staged === null || iscsiPreviewState.operation !== null;
}
function parseNASRestoreJSON(text) {
  return JSON.parse(text, (key, value, context) => {
    if (key !== "capacity_bytes" || typeof value !== "number") return value;
    const decimal = context?.source ?? (Number.isSafeInteger(value) ? String(value) : "");
    if (!/^[1-9][0-9]{0,18}$/.test(decimal)) throw new Error("Unverifiable NAS backing capacity");
    return Number.isSafeInteger(value) ? value : BigInt(decimal);
  });
}

function nasRestoreEntries(c, capacities) {
  const invalid = () => { throw new Error("Complete NAS review is unavailable. Nothing was saved."); };
  const fields = (o, required, optional = []) => {
    if (!o || typeof o !== "object" || Array.isArray(o) || required.some((k) => !Object.hasOwn(o, k)) || Object.keys(o).some((k) => ![...required, ...optional].includes(k))) invalid();
  };
  const text = (v) => { if (typeof v !== "string" || !v.length || v.length > 1024) invalid(); return v; };
  fields(c, ["format", "schema_version", "revision", "file_services", "iscsi"]);
  checkedServiceReviewDocument(c.file_services);
  const i = c.iscsi, r = c.revision;
  fields(i, ["format", "schema_version", "revision", "volume_revision", "backings", "targets"]);
  if (c.format !== "phantowd-nas-service-config" || c.schema_version !== 1 || !Number.isSafeInteger(r) || r < 1 ||
      [c.file_services.revision, i.revision, i.volume_revision].some((v) => v !== r) ||
      i.format !== "phantowd-iscsi-policy" || i.schema_version !== 1 || !Array.isArray(i.backings) || i.backings.length > 64 || !Array.isArray(i.targets) || i.targets.length > 16) invalid();
  capacities ??= {};
  if (!capacities || typeof capacities !== "object" || Array.isArray(capacities) || Object.keys(capacities).length !== i.backings.length) invalid();
  const rows = new Map(), put = (kind, parts, value) => {
    const key = JSON.stringify([kind, ...parts.map(text)]);
    if (rows.has(key)) invalid(); rows.set(key, { kind, object: parts.join(" / "), value });
  };
  for (const b of i.backings) {
    fields(b, ["id", "volume_id", "relative_path", "capacity_bytes", "block_size", "allocation"]);
    const bytes = capacities[b.id];
    const capacity = b.capacity_bytes;
    if ((!Number.isSafeInteger(capacity) && typeof capacity !== "bigint") || bytes !== String(capacity) ||
        !/^[1-9][0-9]{0,18}$/.test(bytes) || BigInt(bytes) > 9223372036854775807n || ![512, 4096].includes(b.block_size) ||
        BigInt(bytes) % BigInt(b.block_size) !== 0n || !["preallocated", "sparse"].includes(b.allocation)) invalid();
    put("iSCSI backing", [b.id], `Volume: ${text(b.volume_id)}\nFile: ${text(b.relative_path)}\nCapacity: ${bytes} bytes\nBlock size: ${b.block_size} bytes\nAllocation: ${b.allocation}`);
  }
  for (const t of i.targets) {
    fields(t, ["id", "name", "state", "luns", "initiators"]);
    if (!["enabled", "disabled"].includes(t.state) || !Array.isArray(t.luns) || t.luns.length < 1 || t.luns.length > 16 || !Array.isArray(t.initiators) || t.initiators.length < 1 || t.initiators.length > 32) invalid();
    put("iSCSI target", [t.id], `Name: ${text(t.name)}\nDesired state: ${t.state}`);
    for (const l of t.luns) {
      fields(l, ["id", "number", "backing_id", "access"]);
      if (!Number.isSafeInteger(l.number) || l.number < 0 || l.number > 65535 || !["ro", "rw"].includes(l.access)) invalid();
      put("iSCSI LUN", [t.id, l.id], `Number: ${l.number}\nBacking: ${text(l.backing_id)}\nAccess: ${l.access}`);
    }
    for (const peer of t.initiators) {
      fields(peer, ["name", "authentication", "grants"]);
      const auth = peer.authentication;
      fields(auth, ["mode", "initiator_user", "initiator_secret_ref"], ["target_user", "target_secret_ref"]);
      const labels = { mode: "Mode", initiator_user: "Initiator user", initiator_secret_ref: "Initiator secret reference", target_user: "Target user", target_secret_ref: "Target secret reference" };
      put("iSCSI initiator", [t.id, peer.name], Object.keys(labels).filter((k) => Object.hasOwn(auth, k)).map((k) => `${labels[k]}: ${text(auth[k])}`).join("\n"));
      if (!Array.isArray(peer.grants) || peer.grants.length < 1 || peer.grants.length > 16) invalid();
      for (const g of peer.grants) {
        fields(g, ["lun_id", "access"]); if (!["ro", "rw"].includes(g.access)) invalid();
        put("iSCSI grant", [t.id, peer.name, g.lun_id], `Access: ${g.access}`);
      }
    }
  }
  return rows;
}
function comparableNASRestore(c, ignoreRevision = true) {
  c = JSON.parse(JSON.stringify(c, (key, value) => key === "capacity_bytes" ? String(value) : value));
  const f = c.file_services;
  if (ignoreRevision) c.revision = f.revision = f.shares.revision = f.nfs.revision = f.nfs.volume_revision = c.iscsi.revision = c.iscsi.volume_revision = 0;
  return c;
}
function nasRestoreOrder(c) {
  const rows = [], walk = (v, path) => {
    if (Array.isArray(v)) {
      const id = (item) => item.id ?? item.user_id ?? item.network ?? item.name ?? item.lun_id;
      if (v.length) rows.push(`${path}: ${v.map(id).join(", ")}`);
      v.forEach((item) => walk(item, path + "/" + id(item)));
    } else if (v && typeof v === "object") for (const key of Object.keys(v).sort()) walk(v[key], path + "/" + key);
  };
  walk(c, "NAS"); return rows.join("\n");
}
async function previewNASRestore() {
  return previewNASRestoreSource(null);
}
async function previewNASRestoreSource(source) {
  if (serviceState.attempted !== null) return;
  if (source && (nasRestoreState.attempted !== null || !source.current())) return;
  return serviceOperation(async (request, session, current, signal) => {
    invalidateServiceDraft();
    const pending = nasRestoreState.attempted, file = byId("nas-restore-file").files?.[0], generation = policyGeneration;
    setText("nas-restore-status", pending ? "Comparing the saved configuration with the attempted backup." : "Preparing the complete configuration review.");
    let backup = source?.backup ?? pending?.backup;
    if (!pending && !source) {
      if (byId("nas-restore-file").files?.length !== 1 || !file || !Number.isSafeInteger(file.size) || file.size < 1 || file.size > 656384) throw new Error("Choose one complete NAS JSON backup of at most 656384 bytes.");
      const bytes = await readServiceBackupFile(file, signal);
      if (bytes.byteLength !== file.size) throw new Error("Backup changed while reading.");
      backup = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
    }
    const unchanged = () => current() && generation === policyGeneration && (pending ? nasRestoreState.attempted === pending : source ? source.current() : byId("nas-restore-file").files?.[0] === file);
    if (!unchanged()) return;
    const before = await request(nasConfigurationPath, { method: "GET", headers: { Accept: "application/json" } });
    if (!unchanged()) return;
    if (before?.schema_version !== 1 || before.scope !== "stored-desired-nas-policy-only" || before.saved !== false || before.applied !== false || before.activation_available !== false || before.revision !== before.configuration?.revision || !Number.isSafeInteger(before.revision + 1)) throw new Error("Saved NAS configuration is unavailable for restore.");
    const oldEntries = nasRestoreEntries(before.configuration, before.backing_capacities), expected = before.revision;
    if (source && !sameServiceDocument(comparableNASRestore(before.configuration, false), comparableNASRestore(source.baseline, false))) throw new Error("Saved configuration changed since this draft began. Reload it and prepare the addition again. Nothing was saved.");
    const headers = await session(); headers["X-PhantoWD-Expected-Revision"] = String(expected);
    if (!unchanged()) return;
    const reply = await request("/api/v1/nas-services/restore-preview", { method: "POST", headers, body: backup });
    if (!unchanged()) return;
    if (reply?.schema_version !== 1 || reply.scope !== "nas-policy-restore-preview-only" || reply.expected_revision !== expected || typeof reply.candidate_json !== "string" ||
        new TextEncoder().encode(reply.candidate_json).length > 656128 || typeof reply.matches_current !== "boolean" || reply.saved !== false || reply.applied !== false || reply.runtime_validated !== false || reply.activation_available !== false) throw new Error("Unverified complete restore preview.");
    let candidate;
    try { candidate = parseNASRestoreJSON(reply.candidate_json); } catch { throw new Error("Unverified complete restore candidate. Nothing was saved."); }
    const entries = nasRestoreEntries(candidate, reply.backing_capacities);
    if (source && !sameServiceDocument(comparableNASRestore(candidate), comparableNASRestore(source.candidate))) throw new Error("Unverified iSCSI draft replacement. Nothing was saved.");
    if (candidate.revision !== expected + 1) throw new Error("Restore revision changed. Review again.");
    if (reply.matches_current !== sameServiceDocument(comparableNASRestore(before.configuration), comparableNASRestore(candidate))) throw new Error("Inconsistent complete-definition comparison. Nothing was saved.");
    serviceState.baseline = undefined; byId("service-current").hidden = true; setText("service-document", ""); setText("service-summary", ""); renderServiceTargets(null);
    workspace?.shareInventory();
    if (pending) {
      nasRestoreState.attempted = null; byId("nas-restore-file").value = "";
      setText("nas-restore-status", reply.matches_current ? "Current saved definitions match the attempted backup. This does not confirm receipt of the prior reply. Nothing was retried." : "Current saved definitions differ from the attempted backup. Nothing was retried. Select and review a backup again if still wanted."); return;
    }
    const rows = describeServiceChanges(before.configuration.file_services, candidate.file_services);
    for (const key of new Set([...oldEntries.keys(), ...entries.keys()])) {
      const old = oldEntries.get(key), next = entries.get(key);
      if (old?.value !== next?.value) rows.push({ ...(next ?? old), before: old?.value ?? "Not defined", after: next?.value ?? "Not defined" });
    }
    const oldOrder = nasRestoreOrder(before.configuration), nextOrder = nasRestoreOrder(candidate);
    if (oldOrder !== nextOrder) rows.push({ kind: "Declaration order", object: "Complete NAS configuration", before: oldOrder, after: nextOrder });
    if (rows.length > 512 || (!rows.length && !reply.matches_current)) throw new Error("Complete change review is unavailable. Nothing was saved.");
    renderServiceChanges(rows, "nas-restore-diff", "nas-restore-status"); byId("nas-restore-review").hidden = false;
    if (!reply.matches_current) nasRestoreState.candidate = { wire: reply.candidate_json, backup, revision: candidate.revision, current: source?.current };
    setText("nas-restore-status", reply.matches_current ? "Saved definitions already match. No save is needed." : `${rows.length} changed entries. Review the complete replacement before saving revision ${candidate.revision}. Missing definitions will be removed from configuration only; data and credentials are not restored and services are not activated.`);
  }, true);
}
async function saveNASRestore() {
  if (!nasRestoreState.candidate || nasRestoreState.attempted !== null || serviceState.attempted !== null || serviceState.busy) return;
  const status = byId("nas-restore-status");
  const fromSave = document.activeElement === byId("nas-restore-save");
  if (fromSave) status.focus();
  await serviceOperation(async (request, session) => {
    setText("nas-restore-status", "Saving the reviewed NAS configuration.");
    const candidate = nasRestoreState.candidate, headers = await session();
    if (nasRestoreState.candidate !== candidate) return;
    if (candidate.current && !candidate.current()) { invalidateServiceDraft(); throw new Error("iSCSI draft changed. Review it again before saving."); }
    nasRestoreState.attempted = candidate; invalidateServiceDraft();
    const reply = await request(nasConfigurationPath, { method: "PUT", headers, body: candidate.wire });
    if (reply?.schema_version !== 1 || reply.scope !== "stored-desired-nas-policy-only" || reply.revision !== candidate.revision || reply.saved !== true || reply.applied !== false || reply.activation_available !== false) throw new Error("Unverified save reply.");
    nasRestoreState.attempted = null; clearNASPolicySummary(); byId("nas-restore-file").value = "";
    setText("nas-restore-status", `Revision ${candidate.revision} confirmed saved. Data and credentials were not restored; services were not activated. Reload configuration before another edit.`);
  }, true);
  const preview = byId("nas-restore-preview");
  if (fromSave && document.activeElement === status && !preview.disabled) preview.focus();
}
