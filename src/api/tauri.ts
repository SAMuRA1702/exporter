import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";

export type { UnlistenFn };

// Canonical Rust wire models (serde snake_case).
export type Role = "sender" | "receiver";
export type DistroFamily = "debian_apt" | "fedora_dnf" | "arch_pacman" | "generic";
export type DeKind = { kde_plasma: { major: number } } | "gnome" | "generic";

export type FirewallStatus =
  | { status: "open" }
  | {
      status: "blocked";
      backend: string;
      missing_ports: string[];
      fix_command: string;
    }
  | { status: "unknown" };

export type KeyringBackend = "k_wallet" | "gnome_keyring" | "none";
export type FlatpakScope = "user" | "system";
export type GpuVendor = "nvidia" | "amd" | "intel" | "unknown";
export type ElevationMode = "pkexec_helper" | "generated_script";
export type DiscoverySource = "mdns" | "udp_broadcast" | "manual";

export interface FlatpakApp {
  id: string;
  scope: FlatpakScope;
  data_bytes: number;
}

export interface AppImageInfo {
  name: string;
  path: string;
  desktop_entry: string | null;
  size_bytes: number;
}

export interface SnapApp {
  name: string;
  classic: boolean;
}

export interface CupsPrinter {
  name: string;
  uri: string;
  paper: string;
  is_default: boolean;
}

export interface HostEntry {
  ip: string;
  hostname: string;
}

export interface GpuInfo {
  vendor: GpuVendor;
  model: string;
  active_driver: string | null;
}

export interface HardwareRecommendation {
  gpu: GpuInfo;
  driver_summary: string;
  install_hint: string;
  action_token: string | null;
  secure_boot_warning: boolean;
  requires_admin: boolean;
}

export interface HomeEntry {
  rel_path: string;
  size_bytes: number;
  is_dir: boolean;
  is_hidden: boolean;
  selected_by_default: boolean;
}

export interface RunningAppWarning {
  app_id: string;
  process_name: string;
  pid: number;
}

export interface SystemProfile {
  hostname: string;
  username: string;
  home_dir: string;
  distro_id: string;
  version_codename: string | null;
  distro_family: DistroFamily;
  de: DeKind;
  free_bytes: number;
  packages: string[];
  aur_packages: string[];
  flatpaks: FlatpakApp[];
  appimages: AppImageInfo[];
  snaps: SnapApp[];
  printers: CupsPrinter[];
  gpus: GpuInfo[];
  secure_boot: boolean;
  keyring_backend: KeyringBackend;
  firewall: FirewallStatus;
  hosts_entries: HostEntry[];
  home_entries: HomeEntry[];
  has_libfuse2: boolean;
  has_snapd: boolean;
  has_flatpak?: boolean;
  user_groups?: string[];
}

export interface TransferItem {
  rel_path: string;
  size_bytes: number;
  is_dir: boolean;
  category: string;
}

export interface DeTransferPlan {
  enabled_by_default: boolean;
  compatible: boolean;
  reason: string;
  items: string[];
  apply_on_next_login: boolean;
}

export interface SystemOpsPlan {
  session_id: string;
  distro_family: DistroFamily;
  target_username: string;
  install_packages: string[];
  install_snaps: SnapApp[];
  hosts_entries: HostEntry[];
  cups_printers: CupsPrinter[];
  add_groups: string[];
  enable_ntsync: boolean;
  set_vm_max_map_count: boolean;
  wifi_powersave_disable: boolean;
  dns_servers: string[];
  install_gpu_driver: string | null;
}

export interface MachineSummary {
  hostname: string;
  username: string;
  distro_id: string;
  version_codename: string | null;
  distro_family: DistroFamily;
  de: DeKind;
  free_bytes: number;
  keyring_backend: KeyringBackend;
  has_flatpak: boolean;
  has_snapd: boolean;
  has_libfuse2: boolean;
  gpus: GpuInfo[];
  secure_boot: boolean;
}

export interface ItemSyncStatus {
  rel_path: string;
  exists_on_receiver: boolean;
  receiver_size_bytes: number;
}

export interface CrossDistroPackageMapping {
  source: string;
  target: string;
}

export interface PeerComparison {
  sender: MachineSummary;
  receiver: MachineSummary;
  item_statuses: ItemSyncStatus[];
  already_installed_flatpaks: string[];
  missing_flatpaks: string[];
  already_installed_appimages: string[];
  missing_appimages: string[];
  already_installed_snaps: string[];
  missing_snaps: string[];
  skipped_snaps_no_snapd: number;
  already_installed_packages: string[];
  mapped_packages: CrossDistroPackageMapping[];
  unmapped_packages: string[];
  missing_groups: string[];
  already_in_groups: string[];
  already_present_hosts: HostEntry[];
  already_present_printers: string[];
}

export interface MigrationPlan {
  session_id: string;
  sender_username: string;
  receiver_username: string;
  items: TransferItem[];
  de_transfer: DeTransferPlan;
  include_keyring: boolean;
  keyring_warning: string | null;
  flatpaks: FlatpakApp[];
  heavy_flatpaks: FlatpakApp[];
  appimages: AppImageInfo[];
  snaps: SnapApp[];
  system_ops: SystemOpsPlan;
  hardware_recommendations: HardwareRecommendation[];
  running_app_warnings: RunningAppWarning[];
  total_selected_bytes: number;
  backup_estimate_bytes: number;
  comparison?: PeerComparison | null;
}

export interface BackupRecord {
  target_path: string;
  backup_path: string | null;
  created_new: boolean;
}

export interface PendingOnlinePlan {
  session_id: string;
  created_at_secs: number;
  flatpaks: FlatpakApp[];
  system_ops: SystemOpsPlan;
}

export interface DiscoveredPeer {
  instance_id: string;
  hostname: string;
  role: Role;
  distro: string;
  de: string;
  free_gb: number;
  addr: string;
  source: DiscoverySource;
}

export interface TransactionSummary {
  session_id: string;
  created_at_secs: number;
  user_home: string;
  backup_count: number;
  installed_flatpak_count: number;
  has_dconf_snapshot: boolean;
  has_system_journal: boolean;
  has_appimage_rollback_script: boolean;
}

export interface InitialStateResponse {
  profile: SystemProfile;
  firewall: FirewallStatus;
  elevation_mode: ElevationMode;
  is_appimage: boolean;
  transactions: TransactionSummary[];
  pending_online: PendingOnlinePlan[];
  active_session_id: string | null;
  current_plan: MigrationPlan | null;
  state_dir: string;
}

export type PairingStatusKind =
  | "awaiting_pin"
  | "awaiting_peer"
  | "retry_required"
  | "pin_rotated"
  | "rate_limited"
  | "paired"
  | "failed";

export interface PairingStatusEvent {
  status: PairingStatusKind;
  role: Role;
  session_id: string | null;
  pin: string | null;
  remaining_attempts: number | null;
  expires_in_secs: number | null;
  peer_hostname: string | null;
  message: string | null;
  comparison?: PeerComparison | null;
}

export interface TransferProgress {
  bytes_done: number;
  total_bytes: number;
  files_done: number;
  total_files: number;
  speed_bps: number;
  current_path: string;
}

export interface TransferLogEvent {
  level: "info" | "warn" | "error";
  message: string;
  timestamp_secs: number;
}

export interface TransferSummary {
  session_id: string;
  files_transferred: number;
  files_skipped_resumed: number;
  files_excluded: number;
  bytes_total: number;
  bytes_transferred: number;
  chunks_sent_or_received: number;
  discarded_stale_checkpoints: number;
  backups: BackupRecord[];
  checkpoint_path: string;
}

export interface TransferDoneEvent {
  session_id: string;
  role: Role;
  success: boolean;
  summary: TransferSummary | null;
  keyring_entries: number;
  queued_online: boolean;
  rollback_script_path: string | null;
  error: string | null;
}

export interface CloseAppsResult {
  terminated_pids: number[];
  remaining: RunningAppWarning[];
}

export interface SystemLayerResult {
  mode: ElevationMode;
  applied: boolean;
  script_path: string | null;
  message: string;
  warnings: string[];
}

export interface RollbackReport {
  session_id: string;
  dry_run: boolean;
  restored_files: string[];
  removed_files: string[];
  skipped_missing_files: string[];
  dconf_restored: boolean;
  uninstalled_flatpaks: string[];
  system_rollback_needed: boolean;
  warnings: string[];
}

export interface RollbackSessionResponse {
  user_report: RollbackReport;
  system_rolled_back: boolean;
  manual_command: string | null;
  system_error: string | null;
  rollback_script_path: string | null;
}

export interface ResumeOnlineResult {
  session_id: string;
  flatpaks_installed: string[];
  system_layer: SystemLayerResult | null;
  completed: boolean;
  logs: string[];
}

// Event names shared with src-tauri/src/state.rs.
export const TAURI_EVENTS = {
  discoveryPeer: "discovery://peer",
  pairingStatus: "pairing://status",
  planReady: "plan://ready",
  transferProgress: "transfer://progress",
  transferLog: "transfer://log",
  transferDone: "transfer://done",
} as const;

export interface LinmoveApi {
  getInitialState(): Promise<InitialStateResponse>;
  startDiscovery(role: Role): Promise<void>;
  stopDiscovery(): Promise<void>;
  connectManualIp(addr: string): Promise<DiscoveredPeer>;
  startPairing(
    role: Role,
    peerAddr?: string | null,
    resumeSessionId?: string | null,
  ): Promise<PairingStatusEvent>;
  submitPin(
    pin: string,
    resumeSessionId?: string | null,
  ): Promise<PairingStatusEvent>;
  getMigrationPlan(): Promise<MigrationPlan>;
  closeRunningApps(appIds: string[]): Promise<CloseAppsResult>;
  submitPlanToReceiver(plan: MigrationPlan): Promise<void>;
  confirmAndStartTransfer(plan?: MigrationPlan | null): Promise<void>;
  rejectTransfer(reason?: string | null): Promise<void>;
  pauseTransfer(): Promise<void>;
  resumeTransfer(): Promise<void>;
  executeSystemLayer(plan: SystemOpsPlan): Promise<SystemLayerResult>;
  rollbackSession(sessionId: string, dryRun: boolean): Promise<RollbackSessionResponse>;
  resumeOnlineSession(sessionId: string): Promise<ResumeOnlineResult>;
  onDiscoveryPeer(handler: (peer: DiscoveredPeer) => void): Promise<UnlistenFn>;
  onPairingStatus(handler: (event: PairingStatusEvent) => void): Promise<UnlistenFn>;
  onPlanReady(handler: (plan: MigrationPlan) => void): Promise<UnlistenFn>;
  onTransferProgress(handler: (progress: TransferProgress) => void): Promise<UnlistenFn>;
  onTransferLog(handler: (entry: TransferLogEvent) => void): Promise<UnlistenFn>;
  onTransferDone(handler: (event: TransferDoneEvent) => void): Promise<UnlistenFn>;
}

export const linmoveApi: LinmoveApi = {
  getInitialState: () => invoke<InitialStateResponse>("get_initial_state"),
  startDiscovery: (role) => invoke<void>("start_discovery", { role }),
  stopDiscovery: () => invoke<void>("stop_discovery"),
  connectManualIp: (addr) => invoke<DiscoveredPeer>("connect_manual_ip", { addr }),
  startPairing: (role, peerAddr = null, resumeSessionId = null) =>
    invoke<PairingStatusEvent>("start_pairing", {
      role,
      peerAddr,
      resumeSessionId,
    }),
  submitPin: (pin, resumeSessionId = null) =>
    invoke<PairingStatusEvent>("submit_pin", { pin, resumeSessionId }),
  getMigrationPlan: () => invoke<MigrationPlan>("get_migration_plan"),
  closeRunningApps: (appIds) => invoke<CloseAppsResult>("close_running_apps", { appIds }),
  submitPlanToReceiver: (plan) => invoke<void>("submit_plan_to_receiver", { plan }),
  confirmAndStartTransfer: (plan = null) =>
    invoke<void>("confirm_and_start_transfer", { plan }),
  rejectTransfer: (reason = null) =>
    invoke<void>("reject_transfer", { reason }),
  pauseTransfer: () => invoke<void>("pause_transfer"),
  resumeTransfer: () => invoke<void>("resume_transfer"),
  executeSystemLayer: (plan) => invoke<SystemLayerResult>("execute_system_layer", { plan }),
  rollbackSession: (sessionId, dryRun) =>
    invoke<RollbackSessionResponse>("rollback_session", { sessionId, dryRun }),
  resumeOnlineSession: (sessionId) =>
    invoke<ResumeOnlineResult>("resume_online_session", { sessionId }),
  onDiscoveryPeer: (handler) =>
    listen<DiscoveredPeer>(TAURI_EVENTS.discoveryPeer, (ev) => handler(ev.payload)),
  onPairingStatus: (handler) =>
    listen<PairingStatusEvent>(TAURI_EVENTS.pairingStatus, (ev) => handler(ev.payload)),
  onPlanReady: (handler) =>
    listen<MigrationPlan>(TAURI_EVENTS.planReady, (ev) => handler(ev.payload)),
  onTransferProgress: (handler) =>
    listen<TransferProgress>(TAURI_EVENTS.transferProgress, (ev) => handler(ev.payload)),
  onTransferLog: (handler) =>
    listen<TransferLogEvent>(TAURI_EVENTS.transferLog, (ev) => handler(ev.payload)),
  onTransferDone: (handler) =>
    listen<TransferDoneEvent>(TAURI_EVENTS.transferDone, (ev) => handler(ev.payload)),
};

export function extractErrorMessage(error: unknown): string {
  if (error instanceof Error && error.message.length > 0) {
    return error.message;
  }
  if (typeof error === "string" && error.length > 0) {
    return error;
  }
  return "Unexpected IPC error";
}

export function isValidPin(pin: string): boolean {
  return /^[0-9]{6}$/.test(pin);
}

function isValidPort(raw: string): boolean {
  if (!/^[0-9]{1,5}$/.test(raw)) {
    return false;
  }
  const port = Number(raw);
  return port >= 1 && port <= 65535;
}

function isValidIpv4(raw: string): boolean {
  const parts = raw.split(".");
  if (parts.length !== 4) {
    return false;
  }
  return parts.every((part) => {
    if (!/^[0-9]{1,3}$/.test(part)) {
      return false;
    }
    const num = Number(part);
    return num >= 0 && num <= 255;
  });
}

function isValidIpv6(raw: string): boolean {
  if (raw.length === 0 || raw.includes(":::")) {
    return false;
  }
  const doubleColonParts = raw.split("::");
  if (doubleColonParts.length > 2) {
    return false;
  }
  const parseGroups = (segment: string): string[] | null => {
    if (segment === "") {
      return [];
    }
    const groups = segment.split(":");
    for (let i = 0; i < groups.length; i += 1) {
      const g = groups[i];
      if (g === undefined || g.length === 0) {
        return null;
      }
      if (i === groups.length - 1 && g.includes(".")) {
        if (!isValidIpv4(g)) {
          return null;
        }
        continue;
      }
      if (!/^[0-9a-fA-F]{1,4}$/.test(g)) {
        return null;
      }
    }
    return groups;
  };
  const countWords = (groups: string[]): number =>
    groups.reduce((acc, g) => acc + (g.includes(".") ? 2 : 1), 0);

  if (doubleColonParts.length === 2) {
    const left = parseGroups(doubleColonParts[0] ?? "");
    const right = parseGroups(doubleColonParts[1] ?? "");
    if (left === null || right === null) {
      return false;
    }
    return countWords(left) + countWords(right) < 8;
  }
  const groups = parseGroups(raw);
  return groups !== null && countWords(groups) === 8;
}

export function isValidPeerAddress(input: string): boolean {
  const trimmed = input.trim();
  if (trimmed.length === 0) {
    return false;
  }
  if (trimmed.startsWith("[")) {
    const closeIdx = trimmed.indexOf("]");
    if (closeIdx === -1) {
      return false;
    }
    const host = trimmed.slice(1, closeIdx);
    if (!isValidIpv6(host)) {
      return false;
    }
    const rest = trimmed.slice(closeIdx + 1);
    if (rest.length === 0) {
      return true;
    }
    return rest.startsWith(":") && isValidPort(rest.slice(1));
  }
  const colons = trimmed.split(":").length - 1;
  if (colons === 0) {
    return isValidIpv4(trimmed);
  }
  if (colons === 1) {
    const idx = trimmed.indexOf(":");
    const host = trimmed.slice(0, idx);
    const port = trimmed.slice(idx + 1);
    return isValidIpv4(host) && isValidPort(port);
  }
  return isValidIpv6(trimmed);
}

export function formatDeKind(de: DeKind): string {
  if (typeof de === "string") {
    return de === "gnome" ? "GNOME" : "Generic";
  }
  return `KDE Plasma ${de.kde_plasma.major}`;
}

export function formatDeString(de: string): string {
  if (de.startsWith("kde_plasma_")) {
    const major = de.slice("kde_plasma_".length);
    return `KDE Plasma ${major}`;
  }
  if (de === "gnome") {
    return "GNOME";
  }
  if (de === "generic") {
    return "Generic";
  }
  return de;
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) {
    return `${bytes} B`;
  }
  const units = ["KB", "MB", "GB", "TB"];
  let value = bytes / 1024;
  let unitIdx = 0;
  while (value >= 1024 && unitIdx < units.length - 1) {
    value /= 1024;
    unitIdx += 1;
  }
  const unit = units[unitIdx] ?? "TB";
  return `${value.toFixed(value >= 100 ? 0 : 1)} ${unit}`;
}

export function formatCountdown(totalSecs: number): string {
  const clamped = Math.max(0, Math.floor(totalSecs));
  const mins = Math.floor(clamped / 60);
  const secs = clamped % 60;
  return `${String(mins).padStart(2, "0")}:${String(secs).padStart(2, "0")}`;
}

export const MIN_SPACE_RESERVE_BYTES = 2 * 1024 * 1024 * 1024;
export const GIB_BYTES = 1024 * 1024 * 1024;

export interface SpaceRequirement {
  selectedBytes: number;
  backupEstimateBytes: number;
  reserveBytes: number;
  totalRequiredBytes: number;
}

export function calculateSpaceRequirement(
  selectedBytes: number,
  backupEstimateBytes: number,
): SpaceRequirement {
  const safeSelected = Math.max(0, selectedBytes);
  const safeBackup = Math.max(0, backupEstimateBytes);
  const reserveBytes = Math.max(
    Math.floor(safeSelected / 20),
    MIN_SPACE_RESERVE_BYTES,
  );
  return {
    selectedBytes: safeSelected,
    backupEstimateBytes: safeBackup,
    reserveBytes,
    totalRequiredBytes: safeSelected + safeBackup + reserveBytes,
  };
}

export function hasSystemOpsPayload(plan: SystemOpsPlan): boolean {
  return (
    plan.install_packages.length > 0 ||
    plan.install_snaps.length > 0 ||
    plan.hosts_entries.length > 0 ||
    plan.cups_printers.length > 0 ||
    plan.add_groups.length > 0 ||
    plan.enable_ntsync ||
    plan.set_vm_max_map_count ||
    plan.wifi_powersave_disable ||
    plan.dns_servers.length > 0 ||
    plan.install_gpu_driver !== null
  );
}

export function countSystemOps(plan: SystemOpsPlan): number {
  let count = 0;
  count += plan.install_packages.length;
  count += plan.install_snaps.length;
  count += plan.hosts_entries.length;
  count += plan.cups_printers.length;
  count += plan.add_groups.length;
  if (plan.enable_ntsync) count += 1;
  if (plan.set_vm_max_map_count) count += 1;
  if (plan.wifi_powersave_disable) count += 1;
  if (plan.dns_servers.length > 0) count += 1;
  if (plan.install_gpu_driver !== null) count += 1;
  return count;
}
