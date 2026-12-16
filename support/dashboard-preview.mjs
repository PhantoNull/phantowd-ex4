// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

// Host-only visual preview for the QEMU dashboard. Synthetic fixture data is
// clearly identified in the page; this server is not part of firmware images.
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { fileURLToPath, pathToFileURL } from "node:url";
import { dirname, join } from "node:path";

const host = "127.0.0.1";
const port = Number(process.env.PHANTOWD_PREVIEW_PORT || 18081);
const uiDirectory = join(dirname(fileURLToPath(import.meta.url)), "..", "src", "phantowd-api", "ui");
if (!Number.isInteger(port) || port < 1024 || port > 65535) {
  throw new Error("PHANTOWD_PREVIEW_PORT must be an unprivileged TCP port");
}

const systemFixture = {
  schema_version: 1,
  target: "ui-preview-fixture",
  mode: "development",
  flashable: false,
  hardware_validated: false,
  architecture: "arm",
  goarm: "5",
  kernel: "6.18.54-preview",
  effective_uid: 100,
};

const previewStart = Date.now();
const exampleCPU = [21, 28, 26, 37, 32, 54, 46, 34, 30, 25, 30, 22, 38, 51, 42, 34, 27, 24, 21, 27, 33];
const exampleMemory = (index) => Math.round(47 + 6 * Math.sin(index / 5) + 2 * Math.sin(index / 2));

function systemSample() {
  const now = Date.now();
  const intervalIndex = 100 + Math.floor(Math.max(0, now - previewStart) / 10_000);
  const total = 257912832;
  const cpu = (index) => exampleCPU[index % exampleCPU.length];
  const cycles = Math.floor(intervalIndex / exampleCPU.length);
  const remaining = intervalIndex % exampleCPU.length;
  const cycleBusy = exampleCPU.reduce((sum, value) => sum + value, 0);
  const busy = cycles * cycleBusy + exampleCPU.slice(0, remaining).reduce((sum, value) => sum + value, 0);
  return {
    ...systemFixture,
    observed_at: new Date(now).toISOString(),
    uptime_seconds: 123456 + Math.max(0, now - previewStart) / 1000,
    memory: { total_bytes: total, available_bytes: Math.round(total * (1 - exampleMemory(intervalIndex) / 100)) },
    cpu: { total_ticks: intervalIndex * 1_000, idle_ticks: intervalIndex * 1_000 - busy * 10 },
    preview_history: Array.from({ length: 60 }, (_, offset) => {
      const index = intervalIndex - 60 + offset;
      return { cpu: cpu(index), memory: exampleMemory(index) };
    }),
  };
}

const storageFixture = {
  // Simulate the current API envelope; the system banner identifies every
  // value as synthetic. This does not collect or qualify real sysfs evidence.
  schema_version: 2,
  scope: "kernel-sysfs-only",
  inventory_read_only: true,
  block_devices_opened: false,
  content_read: false,
  mutations_performed: false,
  stable_identity_available: false,
  device_count: 3,
  observations: [
    { name: "sda", kind: "block", major: 8, minor: 0, size_bytes: 2000398934016, read_only: false, removable: false, serial_status: "present", wwn_status: "present" },
    { name: "sda1", kind: "partition", major: 8, minor: 1, size_bytes: 536870912, read_only: false, removable: false, partition_number: 1 },
    { name: "sdb", kind: "block", major: 8, minor: 16, size_bytes: 2000398934016, read_only: true, removable: false, serial_status: "unavailable", wwn_status: "unavailable" },
  ],
  limitations: ["synthetic preview fixture; no device was examined"],
};

const arraysFixture = {
  schema_version: 1,
  observed_at: new Date().toISOString(),
  status: "available",
  read_only: true,
  block_devices_opened: false,
  disk_content_read: false,
  mutations_performed: false,
  array_count: 3,
  arrays: [
    {
      name: "md0", level: "raid1", state: "clean", health: "healthy",
      expected_devices: 2, active_devices: 2, degraded_devices: 0,
      sync_action: "idle",
      members: [{ name: "sda2", state: "active" }, { name: "sdb2", state: "active" }],
    },
    {
      name: "md1", level: "raid1", state: "active", health: "degraded",
      expected_devices: 2, active_devices: 1, degraded_devices: 1,
      sync_action: "recover", sync_progress_percent: 62.5,
      members: [{ name: "sda3", state: "active" }, { name: "sdb3", state: "faulty" }],
    },
    {
      name: "md2", level: "raid1", state: "active", health: "paused",
      expected_devices: 2, active_devices: 2, degraded_devices: 0,
      sync_action: "frozen",
      members: [{ name: "sda4", state: "active" }, { name: "sdb4", state: "active" }],
    },
  ],
  limitations: ["synthetic preview fixture; no device was examined"],
};

const mountsFixture = {
  schema_version: 1,
  observed_at: new Date().toISOString(),
  // Current API shape, not real mount evidence; the system banner stays synthetic.
  scope: "current-process-mount-namespace",
  read_only: true,
  filesystem_contents_read: false,
  mount_operations_performed: false,
  mount_count: 3,
  mounts: [
    { mount_point: "/", filesystem: "ext4", device_major: 8, device_minor: 1, read_only: true },
    { mount_point: "/srv/media", filesystem: "ext4", device_major: 253, device_minor: 0, read_only: false },
    { mount_point: "/proc", filesystem: "proc", device_major: 0, device_minor: 44, read_only: true },
  ],
  limitations: ["synthetic preview fixture; no device was examined"],
};

const savedFixture = {
  schema_version: 1, scope: "stored-desired-share-policy-only", initialized: true,
  runtime_validated: false, activation_available: false,
  configuration: {
    format: "phantowd-share-config", schema_version: 1, revision: 4,
    volumes: [
      { id: "main-storage", filesystem_uuid: "11111111-2222-3333-4444-555555555555" },
      { id: "archive", filesystem_uuid: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee" },
    ],
    users: [{ id: "alex", name: "alex" }, { id: "casey", name: "casey" }],
    shares: [
      { id: "photos", name: "Family photos", volume_id: "main-storage", relative_path: "photos",
        grants: [{ user_id: "alex", access: "ro" }, { user_id: "casey", access: "rw" }] },
      { id: "documents", name: "Documents", volume_id: "main-storage", relative_path: "documents",
        grants: [{ user_id: "alex", access: "rw" }] },
    ],
  },
};

const fileServiceFixture = {
  schema_version: 1, scope: "development-stored-file-service-policy-only", initialized: true,
  applied: false, runtime_validated: false, activation_available: false,
  configuration: {
    format: "phantowd-file-service-config", schema_version: 1, revision: 4, shares: savedFixture.configuration,
    nfs: {
      format: "phantowd-nfs-policy", schema_version: 1, revision: 4, volume_revision: 4,
      exports: [{ id: "0a000000-0000-4000-8000-000000000001", volume_id: "archive", relative_path: "backup",
        clients: [{ network: "192.0.2.10/32", access: "rw", squash: "all", security: "sys",
          anonymous_uid: 65534, anonymous_gid: 65534 }] }],
    },
  },
};

const assets = new Map([
  ["/", ["index.html", "text/html; charset=utf-8"]],
  ["/assets/app.css", ["app.css", "text/css; charset=utf-8"]],
  ["/assets/app.js", ["app.js", "text/javascript; charset=utf-8"]],
  ["/assets/workspace.js", ["workspace.js", "text/javascript; charset=utf-8"]],
  ["/assets/service-policy.js", ["service-policy.js", "text/javascript; charset=utf-8"]],
  ["/assets/support-bundle.js", ["support-bundle.js", "text/javascript; charset=utf-8"]],
  ["/assets/iscsi-preview.js", ["iscsi-preview.js", "text/javascript; charset=utf-8"]],
  ["/assets/ghost.svg", ["ghost.svg", "image/svg+xml"]],
]);

const nasReadFixtures = new Map([
  ["/api/v1/file-services/configuration", fileServiceFixture],
  ["/api/v1/nas-services/runtime-status", { schema_version: 1, scope: "supervisor-lifecycle",
    services: { smb: "admitted", nfs: "admitted", iscsi: "stopped" } }],
  ["/api/v1/nas-services/volume-capacity", { schema_version: 1, scope: "admitted-data-volumes",
    volumes: [
      { volume_id: "archive", state: "space_available", total_bytes: "1099511627776", used_bytes: "453548546048",
        available_bytes: "604731395276", free_inodes: "3276800" },
      { volume_id: "main-storage", state: "space_available", total_bytes: "3298534883328", used_bytes: "2176907272192",
        available_bytes: "1046898278400", free_inodes: "16874035" },
    ] }],
  ["/api/v1/nas-services/account-review", { schema_version: 1, scope: "stored-account-journals", registry_revision: "8",
    accounts: [
      { id: "alex", name: "alex", desired_state: "enabled", native_status: "confirmed", samba_status: "enabled", samba_revision: "4" },
      { id: "casey", name: "casey", desired_state: "enabled", native_status: "confirmed", samba_status: "enabled", samba_revision: "2" },
      { id: "guest", name: "guest", desired_state: "disabled", native_status: "confirmed", samba_status: "disabled", samba_revision: "3" },
    ] }],
  ["/api/v1/nas-services/samba-session-counts", { schema_version: 1, scope: "recorded-samba-sessions", registry_revision: "8",
    accounts: [{ id: "alex", recorded_sessions: 1 }, { id: "casey", recorded_sessions: 0 }, { id: "guest", recorded_sessions: 0 }] }],
]);

export const createPreviewServer = () => createServer(async (request, response) => {
  response.setHeader("Cache-Control", "no-store");
  response.setHeader("X-Content-Type-Options", "nosniff");
  response.setHeader("Referrer-Policy", "no-referrer");
  response.setHeader("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'");
  const url = new URL(request.url || "/", `http://${host}:${port}`);
  if (request.method !== "GET") {
    response.writeHead(405, { Allow: "GET", "Content-Type": "application/json" });
    response.end('{"error":"method_not_allowed"}\n');
    return;
  }
  if (url.search !== "") {
    response.writeHead(400, { "Content-Type": "application/json" });
    response.end('{"error":"unexpected_input"}\n');
    return;
  }
  if (url.pathname === "/api/v1/auth/status") {
    response.writeHead(200, { "Content-Type": "application/json" });
    response.end('{"authenticated":true,"setup_required":false}\n');
    return;
  }
  if (url.pathname === "/api/v1/shares/configuration") {
    response.writeHead(200, { "Content-Type": "application/json" });
    response.end(JSON.stringify(savedFixture));
    return;
  }
  if (url.pathname === "/api/v1/nas-services/summary") {
    response.writeHead(200, { "Content-Type": "application/json" });
    response.end(JSON.stringify({ schema_version: 1, scope: "stored-desired-nas-policy-summary-only", revision: 4,
      volumes: 2, users: 2, smb_shares: 2, nfs_exports: 1, iscsi_targets: 1, iscsi_backings: 1, iscsi_luns: 1,
      applied: false, activation_available: false }));
    return;
  }
  if (nasReadFixtures.has(url.pathname)) {
    response.writeHead(200, { "Content-Type": "application/json" });
    response.end(JSON.stringify(nasReadFixtures.get(url.pathname)));
    return;
  }
  if (url.pathname === "/api/v1/network/observation") {
    response.writeHead(200, { "Content-Type": "application/json" });
    response.end(JSON.stringify({ schema_version: 1, scope: "local-kernel-network", counts: {
      interfaces: 2, addresses: 3, routes: 4, unresolved_routes: 0,
      rules: 3, unresolved_rules: 0, next_hop_objects: 0, unresolved_next_hop_objects: 0,
    } }));
    return;
  }
  if (["/api/v1/system", "/api/v1/storage", "/api/v1/arrays", "/api/v1/mounts"].includes(url.pathname)) {
    response.writeHead(200, { "Content-Type": "application/json" });
    const fixture = url.pathname.endsWith("/system") ? systemSample() :
      url.pathname.endsWith("/storage") ? storageFixture :
        url.pathname.endsWith("/arrays") ? arraysFixture : mountsFixture;
    response.end(JSON.stringify(fixture));
    return;
  }
  const asset = assets.get(url.pathname);
  if (!asset) {
    response.writeHead(404, { "Content-Type": "application/json" });
    response.end('{"error":"not_found"}\n');
    return;
  }
  if (url.pathname === "/") {
    response.setHeader("Content-Security-Policy", "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'");
  } else {
    response.setHeader("Content-Security-Policy", "default-src 'none'; sandbox");
  }
  try {
    const body = await readFile(join(uiDirectory, asset[0]));
    response.writeHead(200, { "Content-Type": asset[1] });
    response.end(body);
  } catch {
    response.writeHead(500, { "Content-Type": "application/json" });
    response.end('{"error":"preview_asset_unavailable"}\n');
  }
});

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const server = createPreviewServer();
  server.listen(port, host, () => {
    process.stdout.write(`Dashboard preview at http://${host}:${port}/ (synthetic data only)\n`);
  });
  for (const signal of ["SIGINT", "SIGTERM"]) {
    process.on(signal, () => server.close(() => process.exit(0)));
  }
}
