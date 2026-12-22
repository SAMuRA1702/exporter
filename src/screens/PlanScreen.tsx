import {
  AlertTriangle,
  ArrowLeftRight,
  ArrowRight,
  Box,
  ChevronDown,
  ChevronRight,
  Cpu,
  FolderOpen,
  HardDrive,
  KeyRound,
  LoaderCircle,
  Monitor,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from "lucide-react";
import { useEffect, useId, useState, type ReactNode } from "react";

import {
  GIB_BYTES,
  calculateSpaceRequirement,
  countSystemOps,
  extractErrorMessage,
  formatBytes,
  formatDeKind,
  type CupsPrinter,
  type DistroFamily,
  type HostEntry,
  type ItemSyncStatus,
  type KeyringBackend,
  type MachineSummary,
  type MigrationPlan,
  type PeerComparison,
  type RunningAppWarning,
  type SpaceRequirement,
  type TransferItem,
} from "../api/tauri";
import { useI18n } from "../i18n";
import { useWizardStore } from "../store/wizardStore";

function hostEntryKey(entry: HostEntry): string {
  return `${entry.ip}\0${entry.hostname}`;
}

function printerKey(printer: CupsPrinter): string {
  return `${printer.name}\0${printer.uri}`;
}

function isGenericDeEntry(trimmed: string): boolean {
  return (
    trimmed === ".local/share/fonts" ||
    trimmed === ".fonts" ||
    trimmed === ".local/share/icons" ||
    trimmed === ".icons" ||
    trimmed === ".local/share/applications"
  );
}

// Mirrors crates/linmove-core/src/diff.rs::is_de_only_path.
function isDeOnlyPath(relPath: string): boolean {
  const trimmed = relPath.replace(/\/+$/, "");
  if (isGenericDeEntry(trimmed)) {
    return false;
  }
  if (
    trimmed.startsWith(".config/plasma") ||
    trimmed === ".config/kwinrc" ||
    trimmed === ".config/kdeglobals" ||
    trimmed === ".config/kglobalshortcutsrc" ||
    trimmed === ".local/share/plasma" ||
    trimmed === ".local/share/color-schemes" ||
    trimmed === ".local/share/aurorae" ||
    trimmed === ".local/share/wallpapers" ||
    trimmed === ".local/share/backgrounds" ||
    trimmed === ".local/share/themes" ||
    trimmed === ".themes" ||
    trimmed === ".local/share/gnome-shell/extensions" ||
    trimmed === ".config/Kvantum" ||
    trimmed === ".local/share/Kvantum" ||
    trimmed === ".config/gtk-3.0" ||
    trimmed === ".config/gtk-4.0" ||
    trimmed === ".gtkrc-2.0" ||
    trimmed === ".config/systemd/user"
  ) {
    return true;
  }
  const prefixes = [
    ".local/share/plasma/",
    ".local/share/color-schemes/",
    ".local/share/aurorae/",
    ".local/share/wallpapers/",
    ".local/share/backgrounds/",
    ".local/share/themes/",
    ".themes/",
    ".local/share/gnome-shell/extensions/",
    ".config/Kvantum/",
    ".local/share/Kvantum/",
    ".config/gtk-3.0/",
    ".config/gtk-4.0/",
    ".config/systemd/user/",
  ];
  return prefixes.some((prefix) => trimmed.startsWith(prefix));
}

// Mirrors crates/linmove-core/src/diff.rs::is_covered_by_items so we never
// double-subtract AppImages whose bytes are already counted via a parent dir.
function isCoveredByItems(
  appPath: string,
  items: readonly TransferItem[],
): boolean {
  const normalizedTarget = appPath.replace(/\/+$/, "");
  return items.some((item) => {
    const normalizedItem = item.rel_path.replace(/\/+$/, "");
    if (normalizedTarget === normalizedItem) {
      return true;
    }
    if (!item.is_dir || normalizedItem.length === 0) {
      return false;
    }
    return normalizedTarget.startsWith(`${normalizedItem}/`);
  });
}

function AccordionSection({
  icon,
  title,
  subtitle,
  meta,
  defaultOpen = true,
  shield = false,
  children,
}: {
  icon: ReactNode;
  title: string;
  subtitle: string;
  meta?: ReactNode;
  defaultOpen?: boolean;
  shield?: boolean;
  children: ReactNode;
}) {
  const [open, setOpen] = useState(defaultOpen);
  const bodyId = useId();

  return (
    <div className={`accordion-card ${shield ? "is-shield" : ""}`}>
      <button
        type="button"
        className="accordion-trigger"
        aria-expanded={open}
        aria-controls={bodyId}
        onClick={() => setOpen((prev) => !prev)}
      >
        <span className="accordion-title-group">
          <span className="accordion-icon" aria-hidden="true">
            {icon}
          </span>
          <span>
            <span className="accordion-title">{title}</span>
            <span className="accordion-subtitle">{subtitle}</span>
          </span>
        </span>
        <span className="accordion-meta">
          {meta}
          {open ? (
            <ChevronDown size={18} aria-hidden="true" />
          ) : (
            <ChevronRight size={18} aria-hidden="true" />
          )}
        </span>
      </button>
      {open && (
        <div id={bodyId} className="accordion-body">
          {children}
        </div>
      )}
    </div>
  );
}

function SpaceIndicatorBar({
  requirement,
  receiverFreeBytes,
}: {
  requirement: SpaceRequirement;
  receiverFreeBytes: number | null;
}) {
  const { t } = useI18n();
  const insufficient =
    receiverFreeBytes !== null && requirement.totalRequiredBytes > receiverFreeBytes;
  const shortfall = insufficient
    ? requirement.totalRequiredBytes - receiverFreeBytes
    : 0;
  const tight =
    receiverFreeBytes !== null &&
    !insufficient &&
    receiverFreeBytes > 0 &&
    requirement.totalRequiredBytes / receiverFreeBytes > 0.85;

  const denominator =
    receiverFreeBytes !== null && receiverFreeBytes > 0
      ? Math.max(receiverFreeBytes, requirement.totalRequiredBytes)
      : Math.max(requirement.totalRequiredBytes, 1);

  const selectedPct = (requirement.selectedBytes / denominator) * 100;
  const backupPct = (requirement.backupEstimateBytes / denominator) * 100;
  const reservePct = (requirement.reserveBytes / denominator) * 100;

  return (
    <div
      className={`space-card ${insufficient ? "is-insufficient" : tight ? "is-tight" : ""}`}
      data-testid="space-indicator"
    >
      <div className="space-card-top">
        <span className="space-card-title">
          <HardDrive size={17} aria-hidden="true" />
          {t("plan.space.title")}
        </span>
        {receiverFreeBytes !== null ? (
          <span
            className={`badge tabular ${
              insufficient
                ? "badge-danger"
                : tight
                  ? "badge-warning"
                  : "badge-success"
            }`}
          >
            {insufficient
              ? t("plan.space.required", {
                  size: formatBytes(requirement.totalRequiredBytes),
                })
              : t("plan.space.ok")}
          </span>
        ) : (
          <span className="badge">{t("plan.space.unknown")}</span>
        )}
      </div>

      {receiverFreeBytes !== null && (
        <div
          className="space-bar-track"
          role="progressbar"
          aria-label={t("plan.space.title")}
          aria-valuemin={0}
          aria-valuemax={denominator}
          aria-valuenow={Math.min(requirement.totalRequiredBytes, denominator)}
        >
          <div
            className={`space-bar-seg ${insufficient ? "is-overflow" : "is-selected"}`}
            style={{ width: `${selectedPct}%` }}
          />
          <div
            className="space-bar-seg is-backup"
            style={{ width: `${backupPct}%` }}
          />
          <div
            className="space-bar-seg is-reserve"
            style={{ width: `${reservePct}%` }}
          />
        </div>
      )}

      <div className="space-legend tabular">
        <span className="space-legend-item">
          <span className="space-swatch is-selected" aria-hidden="true" />
          {t("plan.space.selected", {
            size: formatBytes(requirement.selectedBytes),
          })}
        </span>
        <span className="space-legend-item">
          <span className="space-swatch is-backup" aria-hidden="true" />
          {t("plan.space.backup", {
            size: formatBytes(requirement.backupEstimateBytes),
          })}
        </span>
        <span className="space-legend-item">
          <span className="space-swatch is-reserve" aria-hidden="true" />
          {t("plan.space.reserve", {
            size: formatBytes(requirement.reserveBytes),
          })}
        </span>
        <span>
          <strong>
            {t("plan.space.required", {
              size: formatBytes(requirement.totalRequiredBytes),
            })}
          </strong>
        </span>
        {receiverFreeBytes !== null && (
          <span>
            {t("plan.space.free", { size: formatBytes(receiverFreeBytes) })}
          </span>
        )}
      </div>

      {insufficient && (
        <p className="field-hint is-error" data-testid="space-warning" role="alert">
          {t("plan.space.insufficient", { shortfall: formatBytes(shortfall) })}
        </p>
      )}
      {tight && (
        <p className="field-hint">{t("plan.space.tight")}</p>
      )}
    </div>
  );
}

function formatDistroFamilyShort(family: DistroFamily): string {
  switch (family) {
    case "debian_apt":
      return "apt";
    case "fedora_dnf":
      return "dnf";
    case "arch_pacman":
      return "pacman";
    case "generic":
      return "generic";
  }
}

function formatDistroLabel(machine: MachineSummary): string {
  const codename =
    machine.version_codename !== null && machine.version_codename.length > 0
      ? ` ${machine.version_codename}`
      : "";
  return `${machine.distro_id}${codename} (${formatDistroFamilyShort(machine.distro_family)})`;
}

function formatKeyringLabel(backend: KeyringBackend): string {
  switch (backend) {
    case "k_wallet":
      return "KWallet";
    case "gnome_keyring":
      return "GNOME Keyring";
    case "none":
      return "—";
  }
}

function deKindSameFamily(a: MachineSummary["de"], b: MachineSummary["de"]): boolean {
  if (typeof a === "string" && typeof b === "string") {
    return a === b;
  }
  return typeof a === "object" && typeof b === "object";
}

function SelectionActions({
  selectedCount,
  totalCount,
  onSelectAll,
  onClearAll,
}: {
  selectedCount: number;
  totalCount: number;
  onSelectAll: () => void;
  onClearAll: () => void;
}) {
  const { t } = useI18n();
  if (totalCount === 0) {
    return null;
  }
  return (
    <div className="plan-subsection-header">
      <span className="field-hint tabular">
        {t("plan.selectedCount", {
          selected: selectedCount,
          total: totalCount,
        })}
      </span>
      <div className="session-row-actions">
        <button
          type="button"
          className="btn btn-ghost btn-sm"
          disabled={selectedCount >= totalCount}
          onClick={onSelectAll}
        >
          {t("plan.selectAll")}
        </button>
        <button
          type="button"
          className="btn btn-ghost btn-sm"
          disabled={selectedCount === 0}
          onClick={onClearAll}
        >
          {t("plan.clearAll")}
        </button>
      </div>
    </div>
  );
}

function PeerComparisonPanel({ comparison }: { comparison: PeerComparison }) {
  const { t } = useI18n();
  const { sender, receiver } = comparison;
  const sameFamily =
    sender.distro_family === receiver.distro_family &&
    sender.distro_family !== "generic";
  const sameDe = deKindSameFamily(sender.de, receiver.de);
  const userChanged = sender.username !== receiver.username;

  const renderMachineCol = (roleLabel: string, m: MachineSummary) => {
    const gpuLabel =
      m.gpus.length > 0
        ? m.gpus
            .map((g) =>
              g.active_driver !== null ? `${g.model} (${g.active_driver})` : g.model,
            )
            .join(", ")
        : t("plan.compare.gpuNone");
    return (
      <div className="compare-col">
        <span className="compare-col-role">{roleLabel}</span>
        <span className="compare-col-host">
          {m.hostname}{" "}
          <span className="field-hint mono">({m.username})</span>
        </span>
        <div className="compare-meta-list">
          <div className="compare-meta-row">
            <span>{t("plan.compare.os")}</span>
            <span className="mono">{formatDistroLabel(m)}</span>
          </div>
          <div className="compare-meta-row">
            <span>{t("plan.compare.de")}</span>
            <span>{formatDeKind(m.de)}</span>
          </div>
          <div className="compare-meta-row">
            <span>{t("plan.compare.freeSpace")}</span>
            <span className="tabular">{formatBytes(m.free_bytes)}</span>
          </div>
          <div className="compare-meta-row">
            <span>{t("plan.compare.keyring")}</span>
            <span>{formatKeyringLabel(m.keyring_backend)}</span>
          </div>
          <div className="compare-meta-row">
            <span>{t("plan.compare.gpu")}</span>
            <span>{gpuLabel}</span>
          </div>
        </div>
      </div>
    );
  };

  return (
    <div className="compare-card" data-testid="peer-comparison-panel">
      <div className="compare-header">
        <span className="compare-title">
          <ArrowLeftRight size={17} aria-hidden="true" />
          {t("plan.compare.title")}
        </span>
        <div className="session-row-actions">
          <span className={`badge ${sameFamily ? "badge-success" : "badge-accent"}`}>
            {sameFamily
              ? t("plan.compare.sameDistro")
              : t("plan.compare.crossDistro")}
          </span>
          <span className={`badge ${sameDe ? "badge-success" : "badge-warning"}`}>
            {sameDe ? t("plan.compare.deSame") : t("plan.compare.deDiff")}
          </span>
          {userChanged && (
            <span className="badge badge-accent">
              {t("plan.compare.userChanged")}
            </span>
          )}
        </div>
      </div>

      <div className="compare-grid">
        {renderMachineCol(t("plan.compare.sender"), sender)}
        {renderMachineCol(t("plan.compare.receiver"), receiver)}
      </div>

      <div className="compare-caps">
        <span className="field-hint">{t("plan.compare.ecosystems")}:</span>
        <span
          className={`badge ${receiver.has_flatpak ? "badge-success" : "badge-warning"}`}
        >
          Flatpak:{" "}
          {receiver.has_flatpak
            ? t("plan.compare.available")
            : t("plan.compare.missing")}
        </span>
        <span
          className={`badge ${receiver.has_libfuse2 ? "badge-success" : "badge-warning"}`}
        >
          libfuse2:{" "}
          {receiver.has_libfuse2
            ? t("plan.compare.available")
            : t("plan.compare.missing")}
        </span>
        <span
          className={`badge ${receiver.has_snapd ? "badge-success" : "badge-warning"}`}
        >
          Snap:{" "}
          {receiver.has_snapd
            ? t("plan.compare.available")
            : t("plan.compare.missing")}
        </span>
      </div>
    </div>
  );
}

function ReceiverPlanView({ plan }: { plan: MigrationPlan | null }) {
  const { t } = useI18n();
  const {
    initialState,
    pairingStatus,
    confirmAndStartTransfer,
    rejectTransfer,
    setStep,
    setError,
  } = useWizardStore();
  const [starting, setStarting] = useState(false);
  const [rejecting, setRejecting] = useState(false);
  const comparison = plan?.comparison ?? pairingStatus?.comparison ?? null;

  if (plan === null) {
    return (
      <section className="screen" data-testid="plan-screen">
        <div className="screen-heading">
          <h1>{t("plan.receiver.title")}</h1>
          <p>{t("plan.receiver.subtitle")}</p>
        </div>
        {comparison !== null && <PeerComparisonPanel comparison={comparison} />}
        <div className="panel empty-state">
          <LoaderCircle size={26} className="spinner" aria-hidden="true" />
          <strong>{t("plan.receiver.waitingTitle")}</strong>
          <span>{t("plan.receiver.waitingDesc")}</span>
        </div>
        <div className="action-row">
          <button
            type="button"
            className="btn btn-secondary"
            onClick={() => setStep(2)}
          >
            {t("common.back")}
          </button>
          <span />
        </div>
      </section>
    );
  }

  const receiverFreeBytes =
    initialState !== null ? initialState.profile.free_bytes : null;
  const spaceReq = calculateSpaceRequirement(
    plan.total_selected_bytes,
    plan.backup_estimate_bytes,
  );
  const insufficient =
    receiverFreeBytes !== null && spaceReq.totalRequiredBytes > receiverFreeBytes;
  const appsCount =
    plan.flatpaks.length +
    plan.appimages.length +
    plan.snaps.length +
    plan.system_ops.install_packages.length;
  const systemOpsCount = countSystemOps(plan.system_ops);

  const handleConfirm = async (): Promise<void> => {
    if (insufficient || starting || rejecting) {
      return;
    }
    setStarting(true);
    setError(null);
    try {
      await confirmAndStartTransfer(plan);
    } catch (err: unknown) {
      setError(extractErrorMessage(err));
    } finally {
      setStarting(false);
    }
  };

  const handleReject = async (): Promise<void> => {
    if (starting || rejecting) {
      return;
    }
    setRejecting(true);
    setError(null);
    try {
      await rejectTransfer("Receiver rejected the migration plan.");
    } catch (err: unknown) {
      setError(extractErrorMessage(err));
    } finally {
      setRejecting(false);
    }
  };

  return (
    <section className="screen" data-testid="plan-screen">
      <div className="screen-heading">
        <h1>{t("plan.receiver.title")}</h1>
        <p>{t("plan.receiver.subtitle")}</p>
      </div>

      {comparison !== null && <PeerComparisonPanel comparison={comparison} />}

      <SpaceIndicatorBar
        requirement={spaceReq}
        receiverFreeBytes={receiverFreeBytes}
      />

      <div className="summary-grid">
        <div className="summary-kv">
          <span className="summary-kv-label">{t("plan.receiver.totalSize")}</span>
          <span className="summary-kv-value tabular">
            {formatBytes(plan.total_selected_bytes)}
          </span>
        </div>
        <div className="summary-kv">
          <span className="summary-kv-label">{t("plan.receiver.filesCount")}</span>
          <span className="summary-kv-value tabular">{plan.items.length}</span>
        </div>
        <div className="summary-kv">
          <span className="summary-kv-label">{t("plan.receiver.keyring")}</span>
          <span className="summary-kv-value">
            {plan.include_keyring
              ? t("plan.receiver.keyringYes")
              : t("plan.receiver.keyringNo")}
          </span>
        </div>
        <div className="summary-kv">
          <span className="summary-kv-label">{t("plan.receiver.appsCount")}</span>
          <span className="summary-kv-value tabular">{appsCount}</span>
        </div>
        <div className="summary-kv">
          <span className="summary-kv-label">{t("plan.receiver.systemCount")}</span>
          <span className="summary-kv-value tabular">{systemOpsCount}</span>
        </div>
      </div>

      {plan.appimages.length > 0 && initialState !== null && (
        <div
          className={`alert ${
            initialState.profile.has_libfuse2 ? "alert-success" : "alert-warning"
          }`}
        >
          <div className="alert-title-row">
            <Box size={16} aria-hidden="true" />
            <span>
              {initialState.profile.has_libfuse2
                ? t("plan.cat.apps.libfusePresent")
                : t("plan.cat.apps.libfuseMissing")}
            </span>
          </div>
        </div>
      )}

      {plan.include_keyring && (
        <div className="alert alert-warning">
          <div className="alert-title-row">
            <KeyRound size={16} aria-hidden="true" />
            <span>{t("plan.cat.keys.keyringToggle")}</span>
          </div>
          <p className="alert-desc">{t("plan.cat.keys.keyringPam")}</p>
          {plan.keyring_warning !== null && (
            <p className="alert-desc">{plan.keyring_warning}</p>
          )}
        </div>
      )}

      <div className="panel">
        <div className="panel-header">
          <h2 className="panel-title">
            <Shield size={18} aria-hidden="true" />
            {t("plan.cat.system.title")}
          </h2>
          <span className="badge badge-accent">
            {t("plan.cat.system.shieldBadge")}
          </span>
        </div>

        <div className="plan-subsection">
          <h3 className="plan-subsection-title">{t("plan.cat.system.hosts")}</h3>
          {plan.system_ops.hosts_entries.length === 0 ? (
            <div className="muted-box">{t("plan.cat.system.hostsEmpty")}</div>
          ) : (
            <div className="diff-viewer" data-testid="receiver-hosts-diff">
              {plan.system_ops.hosts_entries.map((entry) => (
                <div key={hostEntryKey(entry)} className="diff-line">
                  <span>+</span>
                  <span>{entry.ip}</span>
                  <span>{entry.hostname}</span>
                </div>
              ))}
            </div>
          )}
        </div>

        {plan.system_ops.cups_printers.length > 0 && (
          <div className="plan-subsection">
            <h3 className="plan-subsection-title">
              {t("plan.cat.system.printers")}
            </h3>
            <div className="chip-grid">
              {plan.system_ops.cups_printers.map((printer) => (
                <span key={printerKey(printer)} className="badge">
                  {printer.name} ({printer.uri})
                </span>
              ))}
            </div>
          </div>
        )}

        {(plan.system_ops.wifi_powersave_disable ||
          plan.system_ops.dns_servers.length > 0 ||
          plan.system_ops.add_groups.length > 0 ||
          plan.system_ops.enable_ntsync ||
          plan.system_ops.set_vm_max_map_count ||
          plan.system_ops.install_gpu_driver !== null) && (
          <div className="chip-grid">
            {plan.system_ops.wifi_powersave_disable && (
              <span className="badge">wifi.powersave = 2</span>
            )}
            {plan.system_ops.dns_servers.length > 0 && (
              <span className="badge mono">
                {t("plan.cat.system.dns", {
                  servers: plan.system_ops.dns_servers.join(", "),
                })}
              </span>
            )}
            {plan.system_ops.add_groups.map((group) => (
              <span key={group} className="badge mono">
                {t("plan.cat.system.groupItem", { group })}
              </span>
            ))}
            {plan.system_ops.enable_ntsync && (
              <span className="badge mono">ntsync</span>
            )}
            {plan.system_ops.set_vm_max_map_count && (
              <span className="badge mono">vm.max_map_count</span>
            )}
            {plan.system_ops.install_gpu_driver !== null && (
              <span className="badge badge-warning">
                {t("plan.receiver.gpuSelected", {
                  driver: plan.system_ops.install_gpu_driver,
                })}
              </span>
            )}
          </div>
        )}

        {plan.hardware_recommendations.some((r) => r.secure_boot_warning) && (
          <div className="alert alert-warning">
            <div className="alert-title-row">
              <ShieldAlert size={16} aria-hidden="true" />
              <span>{t("plan.cat.system.secureBoot")}</span>
            </div>
          </div>
        )}
      </div>

      <div className="plan-footer">
        <div className="plan-footer-summary">
          <span className="plan-footer-size tabular">
            {formatBytes(plan.total_selected_bytes)}
          </span>
          <span className="plan-footer-note">
            {t("common.session")}: <span className="mono">{plan.session_id}</span>
          </span>
        </div>
        <div className="session-row-actions">
          <button
            type="button"
            className="btn btn-secondary"
            disabled={starting || rejecting}
            onClick={() => setStep(2)}
          >
            {t("common.back")}
          </button>
          <button
            type="button"
            className="btn btn-secondary"
            disabled={starting || rejecting}
            onClick={() => void handleReject()}
          >
            {rejecting
              ? t("plan.receiver.rejecting")
              : t("plan.receiver.reject")}
          </button>
          <button
            type="button"
            className="btn btn-primary"
            disabled={insufficient || starting || rejecting}
            onClick={() => void handleConfirm()}
          >
            {starting ? (
              <>
                <LoaderCircle size={16} className="spinner" aria-hidden="true" />
                {t("plan.receiver.starting")}
              </>
            ) : (
              <>
                <ArrowRight size={16} aria-hidden="true" />
                {t("plan.receiver.accept")}
              </>
            )}
          </button>
        </div>
      </div>
    </section>
  );
}

function SenderPlanView({ plan }: { plan: MigrationPlan }) {
  const { t } = useI18n();
  const {
    initialState,
    selectedPeer,
    pairingStatus,
    closeRunningApps,
    submitPlanToReceiver,
    setStep,
    setError,
  } = useWizardStore();
  const comparison = plan.comparison ?? pairingStatus?.comparison ?? null;
  const itemStatusByPath = new Map<string, ItemSyncStatus>(
    (comparison?.item_statuses ?? []).map((s) => [s.rel_path, s]),
  );
  const alreadyInstalledFlatpaks = new Set(
    comparison?.already_installed_flatpaks ?? [],
  );
  const alreadyInstalledAppImages = new Set(
    comparison?.already_installed_appimages ?? [],
  );
  const alreadyInstalledSnaps = new Set(
    comparison?.already_installed_snaps ?? [],
  );
  const mappedSourcesByTarget = new Map<string, string[]>();
  for (const mapping of comparison?.mapped_packages ?? []) {
    const list = mappedSourcesByTarget.get(mapping.target) ?? [];
    list.push(mapping.source);
    mappedSourcesByTarget.set(mapping.target, list);
  }

  const [runningWarnings, setRunningWarnings] = useState<RunningAppWarning[]>(
    () => plan.running_app_warnings,
  );
  const [closingApps, setClosingApps] = useState(false);
  const [appsFeedback, setAppsFeedback] = useState<"closed" | "remaining" | null>(
    null,
  );

  const [selectedItemPaths, setSelectedItemPaths] = useState<Set<string>>(
    () => new Set(plan.items.map((item) => item.rel_path)),
  );
  const [includeKeyring, setIncludeKeyring] = useState<boolean>(
    plan.include_keyring,
  );
  const [selectedFlatpaks, setSelectedFlatpaks] = useState<Set<string>>(
    () => new Set(plan.flatpaks.map((app) => app.id)),
  );
  const [selectedHeavyFlatpaks, setSelectedHeavyFlatpaks] = useState<Set<string>>(
    () => new Set(),
  );
  const [selectedAppImages, setSelectedAppImages] = useState<Set<string>>(
    () => new Set(plan.appimages.map((app) => app.path)),
  );
  const [selectedSnaps, setSelectedSnaps] = useState<Set<string>>(
    () => new Set(plan.snaps.map((snap) => snap.name)),
  );
  const [selectedPackages, setSelectedPackages] = useState<Set<string>>(
    () => new Set(plan.system_ops.install_packages),
  );
  const [includeDe, setIncludeDe] = useState<boolean>(
    plan.de_transfer.enabled_by_default,
  );
  const [applyOnNextLogin, setApplyOnNextLogin] = useState<boolean>(
    plan.de_transfer.apply_on_next_login,
  );
  const [selectedHosts, setSelectedHosts] = useState<Set<string>>(
    () => new Set(plan.system_ops.hosts_entries.map(hostEntryKey)),
  );
  const [selectedPrinters, setSelectedPrinters] = useState<Set<string>>(
    () => new Set(plan.system_ops.cups_printers.map(printerKey)),
  );
  const [wifiPowersaveDisable, setWifiPowersaveDisable] = useState<boolean>(
    plan.system_ops.wifi_powersave_disable,
  );
  const [includeDns, setIncludeDns] = useState<boolean>(
    plan.system_ops.dns_servers.length > 0,
  );
  const [selectedGroups, setSelectedGroups] = useState<Set<string>>(
    () => new Set(plan.system_ops.add_groups),
  );
  const [enableNtsync, setEnableNtsync] = useState<boolean>(
    plan.system_ops.enable_ntsync,
  );
  const [setVmMaxMapCount, setSetVmMaxMapCount] = useState<boolean>(
    plan.system_ops.set_vm_max_map_count,
  );
  const [selectedGpuDriver, setSelectedGpuDriver] = useState<string | null>(
    plan.system_ops.install_gpu_driver,
  );
  const [submitting, setSubmitting] = useState(false);

  const fileItems = plan.items.filter((item) => item.category === "files");
  const keyAndConfigItems = plan.items.filter(
    (item) => item.category !== "files",
  );
  const aurPackages = initialState?.profile.aur_packages ?? [];

  const toggleInSet = (
    setter: (updater: (prev: Set<string>) => Set<string>) => void,
    key: string,
  ): void => {
    setter((prev) => {
      const next = new Set(prev);
      if (next.has(key)) {
        next.delete(key);
      } else {
        next.add(key);
      }
      return next;
    });
  };

  const deselectedItemBytes = plan.items.reduce(
    (sum, item) =>
      selectedItemPaths.has(item.rel_path) ? sum : sum + item.size_bytes,
    0,
  );
  const deselectedFlatpakBytes = plan.flatpaks.reduce(
    (sum, app) =>
      selectedFlatpaks.has(app.id) ? sum : sum + app.data_bytes,
    0,
  );
  const deselectedAppImageBytes = plan.appimages.reduce(
    (sum, app) =>
      !isCoveredByItems(app.path, plan.items) && !selectedAppImages.has(app.path)
        ? sum + app.size_bytes
        : sum,
    0,
  );
  const selectedHeavyBytes = plan.heavy_flatpaks.reduce(
    (sum, app) =>
      selectedHeavyFlatpaks.has(app.id) ? sum + app.data_bytes : sum,
    0,
  );
  const effectiveSelectedBytes =
    Math.max(
      0,
      plan.total_selected_bytes -
        deselectedItemBytes -
        deselectedFlatpakBytes -
        deselectedAppImageBytes,
    ) + selectedHeavyBytes;

  const spaceReq = calculateSpaceRequirement(
    effectiveSelectedBytes,
    plan.backup_estimate_bytes,
  );

  // Prefer exact Receiver free_bytes from exchanged SystemProfile; fall back to discovery metadata.
  const receiverFreeBytes =
    comparison !== null
      ? comparison.receiver.free_bytes
      : selectedPeer !== null &&
          !(selectedPeer.source === "manual" && selectedPeer.free_gb === 0)
        ? selectedPeer.free_gb * GIB_BYTES
        : null;

  const insufficientSpace =
    receiverFreeBytes !== null && spaceReq.totalRequiredBytes > receiverFreeBytes;

  const filesSize = fileItems.reduce(
    (sum, item) =>
      selectedItemPaths.has(item.rel_path) ? sum + item.size_bytes : sum,
    0,
  );
  const keysSize = keyAndConfigItems.reduce(
    (sum, item) =>
      selectedItemPaths.has(item.rel_path) ? sum + item.size_bytes : sum,
    0,
  );

  const handleCloseApps = async (): Promise<void> => {
    if (runningWarnings.length === 0 || closingApps) {
      return;
    }
    setClosingApps(true);
    setError(null);
    try {
      const appIds = [...new Set(runningWarnings.map((w) => w.app_id))];
      const result = await closeRunningApps(appIds);
      setRunningWarnings(result.remaining);
      setAppsFeedback(result.remaining.length === 0 ? "closed" : "remaining");
    } catch (err: unknown) {
      setError(extractErrorMessage(err));
    } finally {
      setClosingApps(false);
    }
  };

  const handleSubmit = async (): Promise<void> => {
    if (insufficientSpace || submitting) {
      return;
    }
    setSubmitting(true);
    setError(null);

    const optedHeavy = plan.heavy_flatpaks.filter((app) =>
      selectedHeavyFlatpaks.has(app.id),
    );
    const remainingHeavy = plan.heavy_flatpaks.filter(
      (app) => !selectedHeavyFlatpaks.has(app.id),
    );
    const selectedSnapList = plan.snaps.filter((snap) =>
      selectedSnaps.has(snap.name),
    );

    const customizedPlan: MigrationPlan = {
      ...plan,
      items: plan.items.filter(
        (item) =>
          selectedItemPaths.has(item.rel_path) &&
          (includeDe || !isDeOnlyPath(item.rel_path)),
      ),
      de_transfer: {
        ...plan.de_transfer,
        enabled_by_default: includeDe,
        items: includeDe ? plan.de_transfer.items : [],
        apply_on_next_login: includeDe ? applyOnNextLogin : false,
      },
      include_keyring: includeKeyring,
      flatpaks: [
        ...plan.flatpaks.filter((app) => selectedFlatpaks.has(app.id)),
        ...optedHeavy,
      ],
      heavy_flatpaks: remainingHeavy,
      appimages: plan.appimages.filter((app) => selectedAppImages.has(app.path)),
      snaps: selectedSnapList,
      system_ops: {
        ...plan.system_ops,
        install_packages: plan.system_ops.install_packages.filter((pkg) =>
          selectedPackages.has(pkg),
        ),
        install_snaps: selectedSnapList,
        hosts_entries: plan.system_ops.hosts_entries.filter((entry) =>
          selectedHosts.has(hostEntryKey(entry)),
        ),
        cups_printers: plan.system_ops.cups_printers.filter((printer) =>
          selectedPrinters.has(printerKey(printer)),
        ),
        add_groups: plan.system_ops.add_groups.filter((group) =>
          selectedGroups.has(group),
        ),
        enable_ntsync: enableNtsync,
        set_vm_max_map_count: setVmMaxMapCount,
        wifi_powersave_disable: wifiPowersaveDisable,
        dns_servers: includeDns ? plan.system_ops.dns_servers : [],
        install_gpu_driver: selectedGpuDriver,
      },
      running_app_warnings: runningWarnings,
      total_selected_bytes: effectiveSelectedBytes,
    };

    try {
      await submitPlanToReceiver(customizedPlan);
    } catch (err: unknown) {
      setError(extractErrorMessage(err));
    } finally {
      setSubmitting(false);
    }
  };

  const receiverName =
    comparison?.receiver.hostname ??
    selectedPeer?.hostname ??
    plan.receiver_username ??
    "Receiver";

  const selectedFilesCount = fileItems.filter((item) =>
    selectedItemPaths.has(item.rel_path),
  ).length;
  const selectedKeysCount = keyAndConfigItems.filter((item) =>
    selectedItemPaths.has(item.rel_path),
  ).length;
  const selectedGroupsKernelCount =
    selectedGroups.size + (enableNtsync ? 1 : 0) + (setVmMaxMapCount ? 1 : 0);
  const totalGroupsKernelCount = plan.system_ops.add_groups.length + 2;

  return (
    <section className="screen" data-testid="plan-screen">
      <div className="screen-heading">
        <h1>{t("plan.sender.title")}</h1>
        <p>{t("plan.sender.subtitle", { receiver: receiverName })}</p>
      </div>

      {comparison !== null && <PeerComparisonPanel comparison={comparison} />}

      {runningWarnings.length > 0 && (
        <div
          className="alert alert-warning"
          role="alert"
          data-testid="running-apps-banner"
        >
          <div className="alert-header">
            <div className="alert-title-row">
              <AlertTriangle size={18} aria-hidden="true" />
              <span>
                {t("plan.runningApps.title", { count: runningWarnings.length })}
              </span>
            </div>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              disabled={closingApps}
              onClick={() => void handleCloseApps()}
            >
              {closingApps && (
                <LoaderCircle size={14} className="spinner" aria-hidden="true" />
              )}
              {closingApps
                ? t("plan.runningApps.closing")
                : t("plan.runningApps.close")}
            </button>
          </div>
          <p className="alert-desc">{t("plan.runningApps.desc")}</p>
          <div className="app-warning-list">
            {runningWarnings.map((warning) => (
              <span
                key={`${warning.app_id}-${warning.pid}`}
                className="badge badge-warning mono tabular"
              >
                {warning.process_name} (PID {warning.pid})
              </span>
            ))}
          </div>
          {appsFeedback === "remaining" && (
            <p className="field-hint">{t("plan.runningApps.remaining")}</p>
          )}
        </div>
      )}

      {runningWarnings.length === 0 && appsFeedback === "closed" && (
        <div className="alert alert-success" role="status">
          <div className="alert-title-row">
            <ShieldCheck size={16} aria-hidden="true" />
            <span>{t("plan.runningApps.closed")}</span>
          </div>
        </div>
      )}

      <SpaceIndicatorBar
        requirement={spaceReq}
        receiverFreeBytes={receiverFreeBytes}
      />

      {/* 1. Personal files and folders */}
      <AccordionSection
        icon={<FolderOpen size={18} aria-hidden="true" />}
        title={t("plan.cat.files.title")}
        subtitle={t("plan.cat.files.subtitle")}
        meta={
          <span className="badge tabular">
            {formatBytes(filesSize)}
          </span>
        }
      >
        {fileItems.length === 0 ? (
          <div className="muted-box">{t("plan.emptyCategory")}</div>
        ) : (
          <>
            <SelectionActions
              selectedCount={selectedFilesCount}
              totalCount={fileItems.length}
              onSelectAll={() =>
                setSelectedItemPaths((prev) => {
                  const next = new Set(prev);
                  for (const item of fileItems) {
                    next.add(item.rel_path);
                  }
                  return next;
                })
              }
              onClearAll={() =>
                setSelectedItemPaths((prev) => {
                  const next = new Set(prev);
                  for (const item of fileItems) {
                    next.delete(item.rel_path);
                  }
                  return next;
                })
              }
            />
            <div className="check-list">
              {fileItems.map((item) => {
                const syncStatus = itemStatusByPath.get(item.rel_path);
                return (
                  <label key={item.rel_path} className="check-row">
                    <span className="check-row-left">
                      <input
                        type="checkbox"
                        checked={selectedItemPaths.has(item.rel_path)}
                        onChange={() =>
                          toggleInSet(setSelectedItemPaths, item.rel_path)
                        }
                      />
                      <span className="check-row-text">
                        <span className="check-row-name mono">{item.rel_path}</span>
                      </span>
                    </span>
                    <span className="check-row-right">
                      {syncStatus !== undefined && (
                        <span
                          className={`badge ${
                            syncStatus.exists_on_receiver
                              ? "badge-warning"
                              : "badge-success"
                          }`}
                        >
                          {syncStatus.exists_on_receiver
                            ? t("plan.status.existsBackup", {
                                size: formatBytes(syncStatus.receiver_size_bytes),
                              })
                            : t("plan.status.newOnReceiver")}
                        </span>
                      )}
                      <span className="tabular field-hint">
                        {formatBytes(item.size_bytes)}
                      </span>
                    </span>
                  </label>
                );
              })}
            </div>
          </>
        )}
      </AccordionSection>

      {/* 2. Keys, configs, and opt-in keyring */}
      <AccordionSection
        icon={<KeyRound size={18} aria-hidden="true" />}
        title={t("plan.cat.keys.title")}
        subtitle={t("plan.cat.keys.subtitle")}
        meta={<span className="badge tabular">{formatBytes(keysSize)}</span>}
      >
        {keyAndConfigItems.length === 0 ? (
          <div className="muted-box">{t("plan.emptyCategory")}</div>
        ) : (
          <>
            <SelectionActions
              selectedCount={selectedKeysCount}
              totalCount={keyAndConfigItems.length}
              onSelectAll={() =>
                setSelectedItemPaths((prev) => {
                  const next = new Set(prev);
                  for (const item of keyAndConfigItems) {
                    next.add(item.rel_path);
                  }
                  return next;
                })
              }
              onClearAll={() =>
                setSelectedItemPaths((prev) => {
                  const next = new Set(prev);
                  for (const item of keyAndConfigItems) {
                    next.delete(item.rel_path);
                  }
                  return next;
                })
              }
            />
            <div className="check-list">
              {keyAndConfigItems.map((item) => {
                const syncStatus = itemStatusByPath.get(item.rel_path);
                return (
                  <label key={item.rel_path} className="check-row">
                    <span className="check-row-left">
                      <input
                        type="checkbox"
                        checked={selectedItemPaths.has(item.rel_path)}
                        onChange={() =>
                          toggleInSet(setSelectedItemPaths, item.rel_path)
                        }
                      />
                      <span className="check-row-text">
                        <span className="check-row-name mono">{item.rel_path}</span>
                      </span>
                    </span>
                    <span className="check-row-right">
                      {item.category === "keys" && (
                        <span className="badge badge-success">
                          {t("plan.cat.keys.badgeKey")}
                        </span>
                      )}
                      {syncStatus !== undefined && (
                        <span
                          className={`badge ${
                            syncStatus.exists_on_receiver
                              ? "badge-warning"
                              : "badge-success"
                          }`}
                        >
                          {syncStatus.exists_on_receiver
                            ? t("plan.status.existsBackup", {
                                size: formatBytes(syncStatus.receiver_size_bytes),
                              })
                            : t("plan.status.newOnReceiver")}
                        </span>
                      )}
                      <span className="tabular field-hint">
                        {formatBytes(item.size_bytes)}
                      </span>
                    </span>
                  </label>
                );
              })}
            </div>
          </>
        )}

        <div className="plan-subsection">
          <label className="check-row">
            <span className="check-row-left">
              <input
                type="checkbox"
                checked={includeKeyring}
                onChange={(ev) => setIncludeKeyring(ev.target.checked)}
              />
              <span className="check-row-text">
                <span className="check-row-name">
                  {t("plan.cat.keys.keyringToggle")}
                </span>
                <span className="check-row-note">
                  {t("plan.cat.keys.keyringPam")}
                </span>
              </span>
            </span>
          </label>

          {includeKeyring && plan.keyring_warning !== null && (
            <div className="alert alert-warning" data-testid="keyring-warning">
              <div className="alert-title-row">
                <AlertTriangle size={16} aria-hidden="true" />
                <span>{t("plan.cat.keys.keyringWarningTitle")}</span>
              </div>
              <p className="alert-desc">{plan.keyring_warning}</p>
            </div>
          )}
        </div>
      </AccordionSection>

      {/* 3. Apps and profiles */}
      <AccordionSection
        icon={<Box size={18} aria-hidden="true" />}
        title={t("plan.cat.apps.title")}
        subtitle={t("plan.cat.apps.subtitle")}
        meta={
          <span className="badge tabular">
            {plan.flatpaks.length +
              plan.appimages.length +
              plan.snaps.length +
              plan.system_ops.install_packages.length}
          </span>
        }
      >
        {/* Flatpak */}
        <div className="plan-subsection">
          <h3 className="plan-subsection-title">{t("plan.cat.apps.flatpak")}</h3>
          {comparison !== null &&
            !comparison.receiver.has_flatpak &&
            (plan.flatpaks.length > 0 || plan.heavy_flatpaks.length > 0) && (
              <div className="alert alert-warning">
                <p className="alert-desc">
                  {t("plan.status.flatpakMissingOnReceiver")}
                </p>
              </div>
            )}
          {plan.flatpaks.length === 0 ? (
            <div className="muted-box">{t("plan.emptyCategory")}</div>
          ) : (
            <>
              <SelectionActions
                selectedCount={selectedFlatpaks.size}
                totalCount={plan.flatpaks.length}
                onSelectAll={() =>
                  setSelectedFlatpaks(new Set(plan.flatpaks.map((app) => app.id)))
                }
                onClearAll={() => setSelectedFlatpaks(new Set())}
              />
              <div className="check-list">
                {plan.flatpaks.map((app) => {
                  const alreadyOnReceiver = alreadyInstalledFlatpaks.has(app.id);
                  return (
                    <label key={app.id} className="check-row">
                      <span className="check-row-left">
                        <input
                          type="checkbox"
                          checked={selectedFlatpaks.has(app.id)}
                          onChange={() => toggleInSet(setSelectedFlatpaks, app.id)}
                        />
                        <span className="check-row-text">
                          <span className="check-row-name mono">{app.id}</span>
                          <span className="check-row-note">{app.scope}</span>
                        </span>
                      </span>
                      <span className="check-row-right">
                        {comparison !== null && (
                          <span
                            className={`badge ${
                              alreadyOnReceiver ? "badge-success" : "badge-accent"
                            }`}
                          >
                            {alreadyOnReceiver
                              ? t("plan.status.alreadyInstalledDataOnly")
                              : t("plan.status.willInstallAndData")}
                          </span>
                        )}
                        <span className="tabular field-hint">
                          {formatBytes(app.data_bytes)}
                        </span>
                      </span>
                    </label>
                  );
                })}
              </div>
            </>
          )}
        </div>

        {/* Heavy Flatpak (> 5 GiB) */}
        {plan.heavy_flatpaks.length > 0 && (
          <div className="plan-subsection">
            <div className="plan-subsection-header">
              <h3 className="plan-subsection-title">
                {t("plan.cat.apps.heavyFlatpak")}
              </h3>
              <span className="badge badge-warning">
                {t("plan.cat.apps.heavyBadge")}
              </span>
            </div>
            <SelectionActions
              selectedCount={selectedHeavyFlatpaks.size}
              totalCount={plan.heavy_flatpaks.length}
              onSelectAll={() =>
                setSelectedHeavyFlatpaks(
                  new Set(plan.heavy_flatpaks.map((app) => app.id)),
                )
              }
              onClearAll={() => setSelectedHeavyFlatpaks(new Set())}
            />
            <div className="check-list">
              {plan.heavy_flatpaks.map((app) => {
                const alreadyOnReceiver = alreadyInstalledFlatpaks.has(app.id);
                return (
                  <label key={app.id} className="check-row">
                    <span className="check-row-left">
                      <input
                        type="checkbox"
                        checked={selectedHeavyFlatpaks.has(app.id)}
                        onChange={() =>
                          toggleInSet(setSelectedHeavyFlatpaks, app.id)
                        }
                      />
                      <span className="check-row-text">
                        <span className="check-row-name mono">{app.id}</span>
                        <span className="check-row-note">{app.scope}</span>
                      </span>
                    </span>
                    <span className="check-row-right">
                      {comparison !== null && (
                        <span
                          className={`badge ${
                            alreadyOnReceiver ? "badge-success" : "badge-accent"
                          }`}
                        >
                          {alreadyOnReceiver
                            ? t("plan.status.alreadyInstalledDataOnly")
                            : t("plan.status.willInstallAndData")}
                        </span>
                      )}
                      <span className="badge badge-warning tabular">
                        {formatBytes(app.data_bytes)}
                      </span>
                    </span>
                  </label>
                );
              })}
            </div>
          </div>
        )}

        {/* AppImage + libfuse2 */}
        {plan.appimages.length > 0 && (
          <div className="plan-subsection">
            <div className="plan-subsection-header">
              <h3 className="plan-subsection-title">
                {t("plan.cat.apps.appimage")}
              </h3>
              <span
                className={`badge ${
                  comparison !== null
                    ? comparison.receiver.has_libfuse2
                      ? "badge-success"
                      : "badge-warning"
                    : "badge-warning"
                }`}
              >
                {comparison !== null
                  ? comparison.receiver.has_libfuse2
                    ? t("plan.cat.apps.libfusePresent")
                    : t("plan.cat.apps.libfuseMissing")
                  : t("plan.cat.apps.libfuseCheckReceiver")}
              </span>
            </div>
            <SelectionActions
              selectedCount={selectedAppImages.size}
              totalCount={plan.appimages.length}
              onSelectAll={() =>
                setSelectedAppImages(new Set(plan.appimages.map((app) => app.path)))
              }
              onClearAll={() => setSelectedAppImages(new Set())}
            />
            <div className="check-list">
              {plan.appimages.map((app) => {
                const alreadyOnReceiver = alreadyInstalledAppImages.has(app.path);
                return (
                  <label key={app.path} className="check-row">
                    <span className="check-row-left">
                      <input
                        type="checkbox"
                        checked={selectedAppImages.has(app.path)}
                        onChange={() =>
                          toggleInSet(setSelectedAppImages, app.path)
                        }
                      />
                      <span className="check-row-text">
                        <span className="check-row-name">{app.name}</span>
                        <span className="check-row-note mono">{app.path}</span>
                      </span>
                    </span>
                    <span className="check-row-right">
                      {comparison !== null && (
                        <span
                          className={`badge ${
                            alreadyOnReceiver ? "badge-warning" : "badge-success"
                          }`}
                        >
                          {alreadyOnReceiver
                            ? t("plan.status.alreadyPresent")
                            : t("plan.status.newOnReceiver")}
                        </span>
                      )}
                      <span className="tabular field-hint">
                        {formatBytes(app.size_bytes)}
                      </span>
                    </span>
                  </label>
                );
              })}
            </div>
          </div>
        )}

        {/* Snap */}
        {(plan.snaps.length > 0 || (comparison?.skipped_snaps_no_snapd ?? 0) > 0) && (
          <div className="plan-subsection">
            <h3 className="plan-subsection-title">{t("plan.cat.apps.snap")}</h3>
            {(comparison?.skipped_snaps_no_snapd ?? 0) > 0 && plan.snaps.length === 0 ? (
              <div className="muted-box">
                {t("plan.status.snapdMissingOnReceiver", {
                  count: comparison?.skipped_snaps_no_snapd ?? 0,
                })}
              </div>
            ) : (
              <>
                <SelectionActions
                  selectedCount={selectedSnaps.size}
                  totalCount={plan.snaps.length}
                  onSelectAll={() =>
                    setSelectedSnaps(new Set(plan.snaps.map((snap) => snap.name)))
                  }
                  onClearAll={() => setSelectedSnaps(new Set())}
                />
                <div className="check-list">
                  {plan.snaps.map((snap) => {
                    const alreadyOnReceiver = alreadyInstalledSnaps.has(snap.name);
                    return (
                      <label key={snap.name} className="check-row">
                        <span className="check-row-left">
                          <input
                            type="checkbox"
                            checked={selectedSnaps.has(snap.name)}
                            onChange={() => toggleInSet(setSelectedSnaps, snap.name)}
                          />
                          <span className="check-row-text">
                            <span className="check-row-name mono">{snap.name}</span>
                          </span>
                        </span>
                        <span className="check-row-right">
                          {comparison !== null && (
                            <span
                              className={`badge ${
                                alreadyOnReceiver ? "badge-success" : "badge-accent"
                              }`}
                            >
                              {alreadyOnReceiver
                                ? t("plan.status.alreadyPresent")
                                : t("plan.status.willInstall")}
                            </span>
                          )}
                          {snap.classic && (
                            <span className="badge">
                              {t("plan.cat.apps.snapClassic")}
                            </span>
                          )}
                        </span>
                      </label>
                    );
                  })}
                </div>
              </>
            )}
          </div>
        )}

        {/* System packages */}
        <div className="plan-subsection">
          <h3 className="plan-subsection-title">
            {t("plan.cat.apps.packages")}
          </h3>
          {plan.system_ops.install_packages.length === 0 ? (
            <div className="muted-box">{t("plan.cat.apps.packagesEmpty")}</div>
          ) : (
            <>
              <SelectionActions
                selectedCount={selectedPackages.size}
                totalCount={plan.system_ops.install_packages.length}
                onSelectAll={() =>
                  setSelectedPackages(new Set(plan.system_ops.install_packages))
                }
                onClearAll={() => setSelectedPackages(new Set())}
              />
              <div className="check-list">
                {plan.system_ops.install_packages.map((pkg) => {
                  const mappedFrom = mappedSourcesByTarget.get(pkg);
                  return (
                    <label key={pkg} className="check-row">
                      <span className="check-row-left">
                        <input
                          type="checkbox"
                          checked={selectedPackages.has(pkg)}
                          onChange={() => toggleInSet(setSelectedPackages, pkg)}
                        />
                        <span className="check-row-name mono">{pkg}</span>
                      </span>
                      {mappedFrom !== undefined && mappedFrom.length > 0 && (
                        <span className="badge badge-accent mono">
                          {t("plan.status.mappedFrom", {
                            source: mappedFrom.join(", "),
                          })}
                        </span>
                      )}
                    </label>
                  );
                })}
              </div>
            </>
          )}
          {comparison !== null && comparison.already_installed_packages.length > 0 && (
            <details className="compare-details">
              <summary>
                {t("plan.status.alreadyInstalledPkgs", {
                  count: comparison.already_installed_packages.length,
                })}
              </summary>
              <div className="chip-grid">
                {comparison.already_installed_packages.map((pkg) => (
                  <span key={pkg} className="badge badge-success mono">
                    {pkg}
                  </span>
                ))}
              </div>
            </details>
          )}
          {comparison !== null && comparison.unmapped_packages.length > 0 ? (
            <details className="compare-details" open>
              <summary>
                {t("plan.status.unmappedPkgs", {
                  count: comparison.unmapped_packages.length,
                })}
              </summary>
              <div className="chip-grid">
                {comparison.unmapped_packages.map((pkg) => (
                  <span key={pkg} className="badge badge-warning mono">
                    {pkg}
                  </span>
                ))}
              </div>
            </details>
          ) : (
            <p className="field-hint">{t("plan.cat.apps.unmappedNote")}</p>
          )}
        </div>

        {/* AUR reference list */}
        {aurPackages.length > 0 && (
          <div className="plan-subsection">
            <h3 className="plan-subsection-title">
              <Terminal size={15} aria-hidden="true" />
              {t("plan.cat.apps.aur")}
            </h3>
            <p className="field-hint">{t("plan.cat.apps.aurNote")}</p>
            <div className="chip-grid">
              {aurPackages.map((pkg) => (
                <span key={pkg} className="badge mono">
                  {pkg}
                </span>
              ))}
            </div>
          </div>
        )}
      </AccordionSection>

      {/* 4. Desktop environment */}
      <AccordionSection
        icon={<Monitor size={18} aria-hidden="true" />}
        title={t("plan.cat.de.title")}
        subtitle={t("plan.cat.de.subtitle")}
        meta={
          <span
            className={`badge ${
              plan.de_transfer.compatible ? "badge-success" : "badge-warning"
            }`}
          >
            {plan.de_transfer.compatible
              ? t("plan.cat.de.compatible")
              : t("plan.cat.de.incompatible")}
          </span>
        }
      >
        <div className={plan.de_transfer.compatible ? "muted-box" : "alert alert-warning"}>
          <strong>{plan.de_transfer.reason}</strong>
          {!plan.de_transfer.compatible && (
            <p className="alert-desc">{t("plan.cat.de.mismatchNote")}</p>
          )}
        </div>

        <label className="check-row">
          <span className="check-row-left">
            <input
              type="checkbox"
              checked={includeDe}
              onChange={(ev) => {
                const checked = ev.target.checked;
                setIncludeDe(checked);
                setSelectedItemPaths((prev) => {
                  const next = new Set(prev);
                  for (const item of plan.items) {
                    if (isDeOnlyPath(item.rel_path)) {
                      if (checked) {
                        next.add(item.rel_path);
                      } else {
                        next.delete(item.rel_path);
                      }
                    }
                  }
                  return next;
                });
              }}
            />
            <span className="check-row-text">
              <span className="check-row-name">{t("plan.cat.de.toggle")}</span>
              {plan.de_transfer.items.length > 0 && (
                <span className="check-row-note mono">
                  {plan.de_transfer.items.join(", ")}
                </span>
              )}
            </span>
          </span>
        </label>

        {includeDe && plan.de_transfer.compatible && (
          <label className="check-row">
            <span className="check-row-left">
              <input
                type="checkbox"
                checked={applyOnNextLogin}
                onChange={(ev) => setApplyOnNextLogin(ev.target.checked)}
              />
              <span className="check-row-name">
                {t("plan.cat.de.applyNextLogin")}
              </span>
            </span>
          </label>
        )}
      </AccordionSection>

      {/* 5. System settings and hardware (Shield badge) */}
      <AccordionSection
        icon={<Shield size={18} aria-hidden="true" />}
        title={t("plan.cat.system.title")}
        subtitle={t("plan.cat.system.subtitle")}
        shield
        meta={
          <span className="badge badge-accent">
            <Shield size={12} aria-hidden="true" />
            {t("plan.cat.system.shieldBadge")}
          </span>
        }
      >
        {/* /etc/hosts diff */}
        <div className="plan-subsection">
          <h3 className="plan-subsection-title">{t("plan.cat.system.hosts")}</h3>
          {plan.system_ops.hosts_entries.length === 0 ? (
            <div className="muted-box">{t("plan.cat.system.hostsEmpty")}</div>
          ) : (
            <>
              <SelectionActions
                selectedCount={selectedHosts.size}
                totalCount={plan.system_ops.hosts_entries.length}
                onSelectAll={() =>
                  setSelectedHosts(
                    new Set(plan.system_ops.hosts_entries.map(hostEntryKey)),
                  )
                }
                onClearAll={() => setSelectedHosts(new Set())}
              />
              <div className="diff-viewer" data-testid="sender-hosts-diff">
                {plan.system_ops.hosts_entries.map((entry) => {
                  const key = hostEntryKey(entry);
                  const active = selectedHosts.has(key);
                  return (
                    <div
                      key={key}
                      className={active ? "diff-line" : "diff-line-muted"}
                    >
                      <span>{active ? "+" : " "}</span>
                      <span>{entry.ip}</span>
                      <span>{entry.hostname}</span>
                    </div>
                  );
                })}
              </div>
              <div className="check-list">
                {plan.system_ops.hosts_entries.map((entry) => {
                  const key = hostEntryKey(entry);
                  return (
                    <label key={key} className="check-row">
                      <span className="check-row-left">
                        <input
                          type="checkbox"
                          checked={selectedHosts.has(key)}
                          onChange={() => toggleInSet(setSelectedHosts, key)}
                        />
                        <span className="check-row-name mono">
                          {entry.ip} {entry.hostname}
                        </span>
                      </span>
                    </label>
                  );
                })}
              </div>
            </>
          )}
          {comparison !== null && comparison.already_present_hosts.length > 0 && (
            <p className="field-hint">
              {t("plan.status.alreadyHosts", {
                count: comparison.already_present_hosts.length,
              })}
            </p>
          )}
        </div>

        {/* CUPS printers */}
        {(plan.system_ops.cups_printers.length > 0 ||
          (comparison?.already_present_printers.length ?? 0) > 0) && (
          <div className="plan-subsection">
            <h3 className="plan-subsection-title">
              {t("plan.cat.system.printers")}
            </h3>
            {plan.system_ops.cups_printers.length > 0 && (
              <>
                <SelectionActions
                  selectedCount={selectedPrinters.size}
                  totalCount={plan.system_ops.cups_printers.length}
                  onSelectAll={() =>
                    setSelectedPrinters(
                      new Set(plan.system_ops.cups_printers.map(printerKey)),
                    )
                  }
                  onClearAll={() => setSelectedPrinters(new Set())}
                />
                <div className="check-list">
                  {plan.system_ops.cups_printers.map((printer) => {
                    const key = printerKey(printer);
                    return (
                      <label key={key} className="check-row">
                        <span className="check-row-left">
                          <input
                            type="checkbox"
                            checked={selectedPrinters.has(key)}
                            onChange={() => toggleInSet(setSelectedPrinters, key)}
                          />
                          <span className="check-row-text">
                            <span className="check-row-name">{printer.name}</span>
                            <span className="check-row-note mono">
                              {printer.uri} · {printer.paper}
                            </span>
                          </span>
                        </span>
                        {printer.is_default && (
                          <span className="badge badge-accent">
                            {t("plan.cat.system.defaultPrinter")}
                          </span>
                        )}
                      </label>
                    );
                  })}
                </div>
              </>
            )}
            {comparison !== null &&
              comparison.already_present_printers.length > 0 && (
                <p className="field-hint">
                  {t("plan.status.alreadyPrinters", {
                    printers: comparison.already_present_printers.join(", "),
                  })}
                </p>
              )}
          </div>
        )}

        {/* Network tweaks */}
        <div className="plan-subsection">
          <h3 className="plan-subsection-title">
            {t("plan.cat.system.network")}
          </h3>
          <div className="check-list">
            <label className="check-row">
              <span className="check-row-left">
                <input
                  type="checkbox"
                  checked={wifiPowersaveDisable}
                  onChange={(ev) =>
                    setWifiPowersaveDisable(ev.target.checked)
                  }
                />
                <span className="check-row-name">
                  {t("plan.cat.system.wifiPowersave")}
                </span>
              </span>
            </label>
            {plan.system_ops.dns_servers.length > 0 && (
              <label className="check-row">
                <span className="check-row-left">
                  <input
                    type="checkbox"
                    checked={includeDns}
                    onChange={(ev) => setIncludeDns(ev.target.checked)}
                  />
                  <span className="check-row-name mono">
                    {t("plan.cat.system.dns", {
                      servers: plan.system_ops.dns_servers.join(", "),
                    })}
                  </span>
                </span>
              </label>
            )}
          </div>
        </div>

        {/* Groups & kernel tweaks */}
        <div className="plan-subsection">
          <h3 className="plan-subsection-title">
            {t("plan.cat.system.groupsKernel")}
          </h3>
          <SelectionActions
            selectedCount={selectedGroupsKernelCount}
            totalCount={totalGroupsKernelCount}
            onSelectAll={() => {
              setSelectedGroups(new Set(plan.system_ops.add_groups));
              setEnableNtsync(true);
              setSetVmMaxMapCount(true);
            }}
            onClearAll={() => {
              setSelectedGroups(new Set());
              setEnableNtsync(false);
              setSetVmMaxMapCount(false);
            }}
          />
          <div className="check-list">
            {plan.system_ops.add_groups.map((group) => (
              <label key={group} className="check-row">
                <span className="check-row-left">
                  <input
                    type="checkbox"
                    checked={selectedGroups.has(group)}
                    onChange={() => toggleInSet(setSelectedGroups, group)}
                  />
                  <span className="check-row-name">
                    {t("plan.cat.system.groupItem", { group })}
                  </span>
                </span>
              </label>
            ))}
            <label className="check-row">
              <span className="check-row-left">
                <input
                  type="checkbox"
                  checked={enableNtsync}
                  onChange={(ev) => setEnableNtsync(ev.target.checked)}
                />
                <span className="check-row-name">
                  {t("plan.cat.system.ntsync")}
                </span>
              </span>
            </label>
            <label className="check-row">
              <span className="check-row-left">
                <input
                  type="checkbox"
                  checked={setVmMaxMapCount}
                  onChange={(ev) => setSetVmMaxMapCount(ev.target.checked)}
                />
                <span className="check-row-name">
                  {t("plan.cat.system.vmMaxMap")}
                </span>
              </span>
            </label>
          </div>
          {comparison !== null && comparison.already_in_groups.length > 0 && (
            <p className="field-hint">
              {t("plan.status.alreadyInGroups", {
                groups: comparison.already_in_groups.join(", "),
              })}
            </p>
          )}
        </div>

        {/* Hardware Advisor cards */}
        {plan.hardware_recommendations.length > 0 && (
          <div className="plan-subsection">
            <h3 className="plan-subsection-title">
              <Cpu size={15} aria-hidden="true" />
              {t("plan.cat.system.advisor")}
            </h3>
            <div className="advisor-grid">
              {plan.hardware_recommendations.map((rec) => {
                const actionToken = rec.action_token;
                const isSelected =
                  actionToken !== null && selectedGpuDriver === actionToken;
                return (
                  <div
                    key={`${rec.gpu.vendor}-${rec.gpu.model}-${rec.install_hint}`}
                    className="advisor-card"
                  >
                    <div className="advisor-card-top">
                      <div>
                        <div className="advisor-card-model">{rec.gpu.model}</div>
                        <div className="field-hint">
                          {t("plan.cat.system.advisorActive", {
                            driver: rec.gpu.active_driver ?? "—",
                          })}
                        </div>
                      </div>
                      {rec.requires_admin && (
                        <span className="badge badge-accent">
                          <Shield size={12} aria-hidden="true" />
                          {t("plan.cat.system.requiresAdmin")}
                        </span>
                      )}
                    </div>
                    <p className="alert-desc">{rec.driver_summary}</p>
                    {rec.secure_boot_warning && (
                      <div className="alert alert-warning">
                        <div className="alert-title-row">
                          <ShieldAlert size={15} aria-hidden="true" />
                          <span>Secure Boot</span>
                        </div>
                        <p className="alert-desc">
                          {t("plan.cat.system.secureBoot")}
                        </p>
                      </div>
                    )}
                    <label className="check-row">
                      <span className="check-row-left">
                        <input
                          type="checkbox"
                          disabled={actionToken === null}
                          checked={isSelected}
                          onChange={(ev) =>
                            setSelectedGpuDriver(
                              ev.target.checked && actionToken !== null
                                ? actionToken
                                : null,
                            )
                          }
                        />
                        <span className="check-row-name mono">
                          {t("plan.cat.system.advisorToggle", {
                            hint: rec.install_hint,
                          })}
                        </span>
                      </span>
                    </label>
                  </div>
                );
              })}
            </div>
          </div>
        )}
      </AccordionSection>

      <div className="plan-footer">
        <div className="plan-footer-summary">
          <span className="plan-footer-size tabular">
            {formatBytes(effectiveSelectedBytes)}
          </span>
          <span className="plan-footer-note">
            {t("common.session")}: <span className="mono">{plan.session_id}</span>
          </span>
        </div>
        <div className="session-row-actions">
          <button
            type="button"
            className="btn btn-secondary"
            onClick={() => setStep(2)}
          >
            {t("common.back")}
          </button>
          <button
            type="button"
            className="btn btn-primary"
            disabled={insufficientSpace || submitting}
            onClick={() => void handleSubmit()}
          >
            {submitting ? (
              <>
                <LoaderCircle size={16} className="spinner" aria-hidden="true" />
                {t("plan.submitting")}
              </>
            ) : (
              <>
                <ArrowRight size={16} aria-hidden="true" />
                {t("plan.submit")}
              </>
            )}
          </button>
        </div>
      </div>
    </section>
  );
}

export function PlanScreen() {
  const { t } = useI18n();
  const { role, migrationPlan, refreshMigrationPlan, setStep } = useWizardStore();
  const [loadError, setLoadError] = useState<string | null>(null);
  const [retrying, setRetrying] = useState(false);

  useEffect(() => {
    if (role !== "sender" || migrationPlan !== null) {
      return;
    }
    let active = true;
    void refreshMigrationPlan().catch((err: unknown) => {
      if (active) {
        setLoadError(extractErrorMessage(err));
      }
    });
    return () => {
      active = false;
    };
  }, [role, migrationPlan, refreshMigrationPlan]);

  if (role === "receiver") {
    return <ReceiverPlanView plan={migrationPlan} />;
  }

  if (migrationPlan === null) {
    const handleRetry = async (): Promise<void> => {
      setRetrying(true);
      setLoadError(null);
      try {
        await refreshMigrationPlan();
      } catch (err: unknown) {
        setLoadError(extractErrorMessage(err));
      } finally {
        setRetrying(false);
      }
    };

    return (
      <section className="screen" data-testid="plan-screen">
        <div className="screen-heading">
          <h1>{t("plan.sender.title")}</h1>
        </div>
        <div className="panel empty-state">
          {loadError === null ? (
            <>
              <LoaderCircle size={24} className="spinner" aria-hidden="true" />
              <strong>{t("plan.loading")}</strong>
            </>
          ) : (
            <>
              <AlertTriangle size={24} aria-hidden="true" />
              <p className="field-hint is-error">{loadError}</p>
              <button
                type="button"
                className="btn btn-secondary"
                disabled={retrying}
                onClick={() => void handleRetry()}
              >
                {t("plan.retry")}
              </button>
            </>
          )}
        </div>
        <div className="action-row">
          <button
            type="button"
            className="btn btn-secondary"
            onClick={() => setStep(2)}
          >
            {t("common.back")}
          </button>
          <span />
        </div>
      </section>
    );
  }

  return <SenderPlanView key={migrationPlan.session_id} plan={migrationPlan} />;
}
