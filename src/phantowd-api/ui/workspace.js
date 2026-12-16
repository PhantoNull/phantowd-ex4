// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

"use strict";

const PhantoWDWorkspace = (() => {
  const element = (id) => document.getElementById(id);
  const text = (id, value) => { element(id).textContent = value; };
  const views = [...document.querySelectorAll("[data-workspace-view]")];
  const links = [...document.querySelectorAll("[data-workspace-link]")];
  const pages = new Map([
    ["overview", ["Overview", "Capacity, disk arrays and activity at a glance."]],
    ["storage", ["Storage", "Space by volume and the status of each disk array."]],
    ["shares", ["Shared folders", "Find saved SMB shares and NFS exports, and check their services."]],
    ["users", ["File access", "Manage access for accounts that connect to shared folders."]],
    ["settings", ["Settings", "Manage your administrator account and back up NAS settings."]],
    ["technical", ["Technical details", "System diagnostics, device inventory and support reports."]],
    ["my-shares", ["My shared folders", "See which folders you can access and what you can do with them."]],
  ]);
  const interval = 10_000;
  const sampleGap = interval * 2.5;
  const capacityMaxAge = 60_000;
  const historyDuration = 15 * 60_000;
  const historyLimit = historyDuration / interval + 1;
  let folderRequest;
  let suggestionRequest;
  let page = "overview";
  let demo = false;
  let readingEnabled = false;
  // A local NAS can respond even when the browser reports no connectivity.
  // Pause on an interruption until a fresh snapshot or an online event.
  let interrupted = false;
  let capacityObservedAt;
  let sampleTimer;
  let request;
  let previous;
  let points = [];
  const isFileUser = () => demo && element("preview-role").value === "file-user";
  const canSample = () => readingEnabled && !interrupted && page === "overview" &&
    !document.hidden && !element("dashboard-content").hidden;

  function navigate(focus = false) {
    const requested = location.hash.slice(1);
    const next = isFileUser() ? "my-shares" : pages.has(requested) && requested !== "my-shares" ? requested : "overview";
    const changed = page !== next;
    page = next;
    for (const view of views) view.hidden = view.dataset.workspaceView !== page;
    for (const link of links) {
      if (link.dataset.workspaceLink === page) link.setAttribute("aria-current", "page");
      else link.removeAttribute("aria-current");
    }
    element("administrator-navigation").hidden = isFileUser();
    element("refresh").hidden = isFileUser();
    const [title, description] = pages.get(page);
    text("page-title", title);
    text("page-description", description);
    if (changed && focus && !element("dashboard-content").hidden) {
      element("page-title").focus({ preventScroll: true });
      window.scrollTo(0, 0);
    }
    if (changed) loadPage();
    resumeSampling();
  }

  function loadPage() {
    if (!readingEnabled || interrupted || element("dashboard-content").hidden || isFileUser()) return;
    if (page === "storage" && (capacityObservedAt === undefined || performance.now() - capacityObservedAt >= capacityMaxAge)) {
      void loadVolumeSpace({ includeInSupport: false });
    } else if (page === "users") {
      element("account-review-load").click();
    } else if (page === "shares") {
      element("runtime-status-load").click();
      loadServicePolicyIfNeeded();
    }
  }

  function clearAccountFolders() {
    folderRequest?.abort();
    folderRequest = undefined;
  }

  // This independent observation never loads or reconciles the editor. A slow
  // or missing policy must leave the account review and disable action usable.
  async function loadAccountFolders(accounts, rows) {
    clearAccountFolders();
    const controller = new AbortController();
    folderRequest = controller;
    const timer = setTimeout(() => controller.abort(), 10000);
    const cells = rows.map((row) => row.querySelector(".account-folders"));
    try {
      const response = await fetchJSON(servicePath, { signal: controller.signal });
      if (folderRequest !== controller || controller.signal.aborted) return;
      const policy = validateServiceDocument(response)?.shares;
      if (!policy) {
        for (const cell of cells) cell.textContent = "Not configured";
        return;
      }
      const users = new Map(policy.users.map(({ id, name }) => [id, name]));
      const names = new Map(policy.users.map(({ id, name }) => [name, id]));
      const folders = new Map(policy.users.map(({ id }) => [id, []]));
      for (const share of policy.shares) {
        for (const { user_id, access } of share.grants) folders.get(user_id).push([share.name, access]);
      }
      accounts.forEach(({ id, name }, index) => {
        const cell = cells[index];
        if ((users.has(id) && users.get(id) !== name) || (names.has(name) && names.get(name) !== id)) {
          cell.textContent = "Account mismatch · review folder settings";
          cell.classList.add("has-attention");
          return;
        }
        const entries = folders.get(id) ?? [];
        if (!entries.length) { cell.textContent = "None assigned"; return; }
        const list = document.createElement("ul");
        for (const [title, access] of entries) {
          const item = document.createElement("li");
          const mode = document.createElement("span");
          mode.textContent = access === "ro" ? "Read only" : "Read and write";
          item.append(title, mode);
          list.append(item);
        }
        if (entries.length <= 2) cell.replaceChildren(list);
        else {
          const details = document.createElement("details");
          const summary = document.createElement("summary");
          summary.textContent = `${entries.length} folders`;
          details.append(summary, list);
          cell.replaceChildren(details);
        }
      });
    } catch (failure) {
      if (folderRequest !== controller) return;
      if (failure?.status === 401) await recheckRefusedSession("Sign in again to check folder permissions.");
      else for (const cell of cells) cell.textContent = "Unavailable";
    } finally {
      clearTimeout(timer);
      if (folderRequest === controller) folderRequest = undefined;
    }
  }

  function clearUserSuggestions() {
    suggestionRequest?.abort();
    suggestionRequest = undefined;
    element("policy-user-options").replaceChildren();
    text("policy-user-help", "Use an existing file user with SMB enabled.");
  }

  async function suggestFileUsers() {
    clearUserSuggestions();
    if (demo || !readingEnabled || page !== "shares" || !element("share-planner").open ||
        !element("share-editor").open || element("dashboard-content").hidden) return;
    const controller = new AbortController();
    suggestionRequest = controller;
    const timer = setTimeout(() => controller.abort(), 10000);
    try {
      const accounts = await readGrantAccounts(controller.signal);
      if (suggestionRequest !== controller || controller.signal.aborted) return;
      element("policy-user-options").replaceChildren(...accounts.map(({ name }) => new Option(name, name)));
      if (!accounts.length) text("policy-user-help", "No enabled SMB users. Check File access.");
    } catch (failure) {
      if (suggestionRequest !== controller) return;
      if (failure?.status === 401) await recheckRefusedSession("Sign in again to check file users.");
      else text("policy-user-help", "Suggestions unavailable. Usernames are verified when you review changes.");
    } finally {
      clearTimeout(timer);
      if (suggestionRequest === controller) suggestionRequest = undefined;
    }
  }

  function shareInventory(configuration) {
    const list = element("share-inventory");
    list.replaceChildren();
    list.hidden = true;
    element("share-add").hidden = demo || configuration === undefined;
    const choice = element("policy-volume");
    const volumes = configuration?.shares.volumes ?? [];
    choice.replaceChildren(new Option("Enter a filesystem UUID", ""), ...volumes.map(
      ({ id, filesystem_uuid }) => new Option(id, filesystem_uuid)));
    element("policy-volume-choice").hidden = volumes.length === 0;
    useRegisteredVolume();
    if (!configuration) return;
    const ownerNames = new Map(configuration.shares.users.map(({ id, name }) => [id, name]));
    const entries = [
      ...configuration.shares.shares.map((share) => ({
        title: share.name, path: share.relative_path, volume: share.volume_id, protocol: "SMB",
        selection: `smb:${share.id}`,
        rules: share.grants.map(({ user_id, access }) => [ownerNames.get(user_id), access]),
      })),
      ...configuration.nfs.exports.map((entry) => ({
        title: entry.relative_path === "." ? entry.volume_id : entry.relative_path,
        path: entry.relative_path, volume: entry.volume_id, protocol: "NFS", selection: `nfs:${entry.id}`,
        rules: entry.clients.map(({ network, access }) => [network, access]),
      })),
    ];
    for (const { title, path, volume, protocol, selection, rules } of entries) {
      const row = document.createElement("li");
      const identity = document.createElement("div");
      const name = document.createElement("strong");
      name.textContent = title;
      const location = document.createElement("p");
      location.textContent = path === "." ? volume : `${volume} / ${path}`;
      identity.append(name, location);

      const badge = document.createElement("span");
      badge.className = "protocol-badge";
      badge.textContent = protocol;
      const permissions = document.createElement("details");
      const summary = document.createElement("summary");
      const audience = protocol === "SMB" ? (rules.length === 1 ? "user" : "users") :
        (rules.length === 1 ? "client rule" : "client rules");
      summary.textContent = `${rules.length} ${audience}`;
      const permissionList = document.createElement("ul");
      for (const [principal, access] of rules) {
        const permission = document.createElement("li");
        permission.textContent = `${principal} · ${access === "ro" ? "Read only" : "Read and write"}`;
        permissionList.append(permission);
      }
      permissions.append(summary, permissionList);
      row.append(identity, badge, permissions);
      if (!demo) {
        const edit = document.createElement("button");
        edit.type = "button";
        edit.className = "workspace-text-button";
        edit.textContent = "Edit";
        edit.setAttribute("aria-label", `Edit ${protocol} folder ${title}`);
        edit.addEventListener("click", () => {
          const target = element("service-target");
          if (element("service-editor").disabled || ![...target.options].some((option) => option.value === selection)) return;
          element("share-editor").open = true;
          element("share-planner").open = true;
          target.value = selection;
          target.dispatchEvent(new Event("change"));
          element("service-action").focus();
        });
        row.append(edit);
      }
      list.append(row);
    }
    list.hidden = entries.length === 0;
  }

  function useRegisteredVolume() {
    const choice = element("policy-volume");
    choice.value = element("policy-uuid").value;
    element("policy-volume-manual").hidden = Boolean(choice.value);
  }

  function cpuDifference(current, older) {
    if (!current || !older || ![current.total_ticks, current.idle_ticks, older.total_ticks, older.idle_ticks]
      .every((value) => Number.isSafeInteger(value) && value >= 0) ||
      current.idle_ticks > current.total_ticks || older.idle_ticks > older.total_ticks) return null;
    const total = current.total_ticks - older.total_ticks;
    const idle = current.idle_ticks - older.idle_ticks;
    return total > 0 && idle >= 0 && idle <= total ? (total - idle) / total * 100 : null;
  }

  function record(system) {
    const at = performance.now();
    if (previous && system.uptime_seconds < previous.uptime) {
      previous = undefined;
      points = [];
    }
    if (previous && at - previous.at < interval / 2) return;
    let cpu = previous && at - previous.at <= sampleGap ? cpuDifference(system.cpu, previous.cpu) : null;
    const memory = (system.memory.total_bytes - system.memory.available_bytes) / system.memory.total_bytes * 100;
    if (demo && points.length === 0 && Array.isArray(system.preview_history) && system.preview_history.length <= historyLimit - 1) {
      points = system.preview_history.flatMap((sample, index, history) =>
        [sample?.cpu, sample?.memory].every((value) => Number.isFinite(value) && value >= 0 && value <= 100) ?
          [{ at: at - (history.length - index) * interval, cpu: sample.cpu, memory: sample.memory }] : []);
      cpu = points.at(-1)?.cpu ?? null;
    }
    points.push({ at, cpu, memory });
    points = points.filter((sample) => at - sample.at <= historyDuration).slice(-historyLimit);
    previous = { at, cpu: system.cpu, uptime: system.uptime_seconds };
    text("resource-cpu", cpu === null ? "—" : `${Math.round(cpu)}%`);
    text("resource-cpu-detail", cpu === null ? "Waiting for two comparable CPU samples." : "Across all processor cores");
    text("resource-memory", `${Math.round(memory)}%`);
    text("resource-memory-detail", `${mib(system.memory.total_bytes - system.memory.available_bytes)} used of ${mib(system.memory.total_bytes)}`);
    text("resource-status", `${demo ? "Simulated" : "Updated"} ${new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" })} · Every 10 seconds`);
    draw();
  }

  function plot(canvas, samples, metric, since, duration, colors) {
    const { width, height } = canvas.getBoundingClientRect();
    if (width <= 0 || height <= 0) return;
    const scale = Math.min(window.devicePixelRatio || 1, 2);
    canvas.width = Math.round(width * scale);
    canvas.height = Math.round(height * scale);
    const context = canvas.getContext("2d");
    context.scale(scale, scale);
    const top = 9, bottom = height - 10, left = 2, right = width - 38;
    if (right <= left || bottom <= top) return;
    const position = (sample) => [left + (sample.at - since) / duration * (right - left),
      bottom - sample[metric] / 100 * (bottom - top)];
    context.font = "11px system-ui, sans-serif";
    context.textBaseline = "middle";
    context.fillStyle = colors.label;
    context.strokeStyle = colors.grid;
    context.lineWidth = 1;
    for (const mark of [0, 25, 50, 75, 100]) {
      const y = bottom - mark / 100 * (bottom - top);
      context.beginPath();
      context.moveTo(left, y);
      context.lineTo(right, y);
      context.stroke();
      if (mark % 50 === 0) context.fillText(`${mark}%`, right + 8, y);
    }
    const segments = [];
    let segment = [];
    for (const sample of samples) {
      if (sample[metric] === null || (segment.length && sample.at - segment.at(-1).at > sampleGap)) {
        if (segment.length) segments.push(segment);
        segment = [];
      }
      if (sample[metric] !== null) segment.push(sample);
    }
    if (segment.length) segments.push(segment);
    for (const values of segments) {
      const positions = values.map(position);
      const first = positions[0], last = positions.at(-1);
      const trace = () => {
        context.beginPath();
        context.moveTo(...first);
        for (const point of positions.slice(1)) context.lineTo(...point);
      };
      const fill = context.createLinearGradient(0, top, 0, bottom);
      fill.addColorStop(0, colors.fill);
      fill.addColorStop(1, "transparent");
      trace();
      context.lineTo(last[0], bottom);
      context.lineTo(first[0], bottom);
      context.closePath();
      context.fillStyle = fill;
      context.fill();
      trace();
      context.strokeStyle = colors.series;
      context.lineWidth = 2;
      context.lineJoin = "round";
      context.stroke();
      context.beginPath();
      context.arc(...last, 3, 0, Math.PI * 2);
      context.fillStyle = colors.series;
      context.fill();
    }
  }

  function draw() {
    if (page !== "overview" || element("dashboard-content").hidden) return;
    const minutes = element("resource-range").value === "15" ? 15 : 5;
    for (const label of document.querySelectorAll(".chart-range-label")) label.textContent = `${minutes} min ago`;
    const duration = minutes * 60_000;
    const since = performance.now() - duration;
    const samples = points.filter((sample) => sample.at >= since);
    for (const metric of ["cpu", "memory"]) {
      const canvas = element(`${metric}-chart`);
      const values = samples.map((sample) => sample[metric]).filter((value) => value !== null);
      const label = metric === "cpu" ? "Processor utilization" : "Memory usage";
      canvas.setAttribute("aria-label", values.length ?
        `${label} over the last ${minutes} minutes, ${Math.round(Math.min(...values))} to ${Math.round(Math.max(...values))} percent` :
        `${label} over the last ${minutes} minutes. No samples yet.`);
      const style = getComputedStyle(canvas);
      const color = (name) => style.getPropertyValue(`--chart-${name}`).trim();
      plot(canvas, samples, metric, since, duration, { label: color("label"), grid: color("grid"), series: color("series"), fill: color("fill") });
    }
  }

  function cancelPending() {
    clearTimeout(sampleTimer);
    sampleTimer = undefined;
    request?.abort();
    request = undefined;
  }

  function schedule(delay = interval) {
    if (sampleTimer === undefined && !request && canSample()) sampleTimer = setTimeout(sample, delay);
  }

  function resumeSampling() {
    if (!canSample()) {
      cancelPending();
      return;
    }
    if (previous && performance.now() - previous.at > sampleGap) markUnavailable();
    else draw();
    if (capacityObservedAt === undefined || performance.now() - capacityObservedAt >= capacityMaxAge) {
      readCapacity();
    }
    schedule(previous ? interval : 0);
  }

  async function sample() {
    sampleTimer = undefined;
    if (!canSample()) return;
    const controller = new AbortController();
    request = controller;
    const deadline = setTimeout(() => controller.abort(), 8_000);
    try {
      const system = await fetchJSON("/api/v1/system", { signal: controller.signal });
      if (request === controller && canSample()) {
        if (!validSystemObservation(system)) throw new Error("Invalid resource sample");
        record(system);
      }
    } catch (failure) {
      if (request !== controller) return;
      if (failure?.status === 401) await recheckRefusedSession("Your session expired. Sign in again to continue.");
      else markUnavailable();
    } finally {
      clearTimeout(deadline);
      if (request === controller) {
        request = undefined;
        schedule();
      }
    }
  }

  function markUnavailable() {
    previous = undefined;
    if (points.length && points.at(-1).memory !== null) {
      points = [...points, { at: performance.now(), cpu: null, memory: null }].slice(-historyLimit);
    }
    text("resource-status", "Current sample unavailable");
    text("resource-cpu", "—");
    text("resource-cpu-detail", "Current CPU usage is unavailable.");
    text("resource-memory", "—");
    text("resource-memory-detail", "Current memory usage is unavailable.");
    draw();
  }

  function systemObserved(system, loadCurrentView) {
    const first = !readingEnabled;
    demo = system.target === "ui-preview-fixture";
    element("workspace-demo-banner").hidden = !demo;
    element("preview-role-control").hidden = !demo;
    for (const id of ["share-editor", "panel-sessions", "nas-download-panel", "nas-restore-panel", "network-settings"]) {
      element(id).hidden = demo;
    }
    element("settings-demo").hidden = !demo;
    element("backup-demo").hidden = !demo;
    readingEnabled = true;
    interrupted = false;
    if (loadCurrentView && (first || page === "storage" || page === "users")) loadPage();
    record(system);
    schedule();
  }

  function clear() {
    readingEnabled = false;
    clearUserSuggestions();
    cancelPending();
    points = [];
    capacityObservedAt = undefined;
    element("preview-role-control").hidden = true;
    setDetails("account-details-toggle", "account-review-results", "show-account-details", "account details", false);
    setDetails("runtime-details-toggle", "runtime-status-services", "show-runtime-details", "system details", false);
    markUnavailable();
  }

  function setDetails(buttonID, contentID, className, label, expanded) {
    const button = element(buttonID);
    button.setAttribute("aria-expanded", expanded ? "true" : "false");
    button.textContent = `${expanded ? "Hide" : "Show"} ${label}`;
    element(contentID).classList.toggle(className, expanded);
  }

  function arrayStatus(report) {
    const warning = report?.arrays.filter(({ health }) => ["degraded", "paused", "inactive", "unknown"].includes(health)).length;
    const label = warning ? "Storage needs attention" :
      report?.status !== "available" ? "Disk health unavailable" :
      !report.arrays.length ? "No disk arrays detected" :
      report.arrays.some(({ health }) => health === "syncing") ? "Array sync in progress" : "Disk arrays healthy";
    const output = element("overview-storage");
    output.textContent = label;
    output.dataset.tone = warning ? "warning" : "default";
    text("overview-storage-detail", warning
      ? `${warning} ${warning === 1 ? "array needs" : "arrays need"} review`
      : "View disk arrays");
  }

  function serviceStatus(services) {
    const running = Object.values(services ?? {}).filter((state) => state === "admitted").length;
    const warning = Object.values(services ?? {}).includes("review_required");
    const output = element("overview-services");
    output.textContent = warning ? "Services need attention" : services ?
      running === 1 ? "1 service running" : `${running} services running` : "Service status unavailable";
    output.dataset.tone = warning ? "warning" : "default";
  }

  function readCapacity() {
    if (!canSample()) return;
    void loadVolumeSpace({ includeInSupport: false });
  }

  function capacityStatus(volumes, unavailable = "Storage capacity unavailable") {
    capacityObservedAt = volumes ? performance.now() : undefined;
    const showTotal = Boolean(volumes?.length) && volumes.every((volume) => volume.size);
    const meter = element("capacity-meter");
    element("capacity-total").hidden = !showTotal;
    meter.hidden = !showTotal;
    if (!showTotal) {
      text("capacity-used", "—");
      text("capacity-total-size", "");
      meter.value = 0;
      text("capacity-available", volumes?.length === 0 ? "No data volumes mounted" : unavailable);
      return;
    }
    const totals = volumes.reduce((sum, volume) => {
      const hasRoom = volume.state === "space_available";
      return {
        used: sum.used + BigInt(volume.size.used_bytes),
        total: sum.total + BigInt(volume.size.total_bytes),
        available: sum.available + (hasRoom ? BigInt(volume.usage.available_bytes) : 0n),
        limited: sum.limited + Number(!hasRoom),
      };
    }, { used: 0n, total: 0n, available: 0n, limited: 0 });
    const count = `${volumes.length} ${volumes.length === 1 ? "volume" : "volumes"}`;
    const available = `${formatVolumeBytes(totals.available)} available for new files`;
    const attention = totals.limited === 1 ? "1 volume needs attention" : `${totals.limited} volumes need attention`;
    text("capacity-used", `${formatVolumeBytes(totals.used)} used`);
    text("capacity-total-size", `of ${formatVolumeBytes(totals.total)}`);
    text("capacity-available", totals.limited ? `${available} · ${attention}` : `${available} across ${count}`);
    meter.value = Number(totals.used * 1000n / totals.total) / 10;
  }

  window.addEventListener("hashchange", () => navigate(true));
  window.addEventListener("resize", draw);
  window.addEventListener("offline", () => {
    interrupted = true;
    cancelPending();
    if (readingEnabled) markUnavailable();
  });
  window.addEventListener("online", () => {
    interrupted = false;
    resumeSampling();
  });
  document.addEventListener("visibilitychange", resumeSampling);
  element("skip-to-content").addEventListener("click", (event) => {
    event.preventDefault();
    element(element("dashboard-content").hidden ? "main-content" : "page-title").focus();
  });
  element("resource-range").addEventListener("change", draw);
  for (const id of ["share-editor", "share-planner"]) {
    element(id).addEventListener("toggle", () => {
      if (!element(id).open) clearUserSuggestions();
      else if (!suggestionRequest && !element("policy-user-options").childElementCount) void suggestFileUsers();
    });
  }
  element("share-add").addEventListener("click", () => {
    if (element("service-prepare").disabled) return;
    clearPolicyDraft();
    element("service-target").value = "";
    selectServiceTarget();
    element("share-editor").open = true;
    element("share-planner").open = true;
    element(element("policy-volume-choice").hidden ? "policy-uuid" : "policy-volume").focus();
  });
  element("policy-volume").addEventListener("change", () => {
    const uuid = element("policy-uuid");
    uuid.value = element("policy-volume").value;
    element("policy-volume-manual").hidden = Boolean(uuid.value);
    uuid.dispatchEvent(new Event("input", { bubbles: true }));
  });
  element("preview-role").addEventListener("change", () => navigate(true));
  for (const [button, content, style, label] of [
    ["account-details-toggle", "account-review-results", "show-account-details", "account details"],
    ["runtime-details-toggle", "runtime-status-services", "show-runtime-details", "system details"],
  ]) {
    element(button).addEventListener("click", () =>
      setDetails(button, content, style, label, element(button).getAttribute("aria-expanded") !== "true"));
  }
  element("service-target").addEventListener("change", () => {
    if (element("service-target").value) element("share-planner").open = true;
  });
  navigate();
  return Object.freeze({
    systemObserved, arrayStatus, serviceStatus, shareInventory, useRegisteredVolume, capacityStatus, readCapacity, clear,
    clearAccountFolders, loadAccountFolders,
    accountDetails: (available) => { element("account-details-toggle").hidden = !available; },
    runtimeDetails: (available) => { element("runtime-details-toggle").hidden = !available; },
    markUnavailable, isDemo: () => demo,
  });
})();
