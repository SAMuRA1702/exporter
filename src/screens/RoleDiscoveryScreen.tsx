import {
  AlertTriangle,
  ArrowRight,
  Check,
  CloudDownload,
  Copy,
  HardDrive,
  Laptop,
  LoaderCircle,
  MonitorDown,
  Network,
  Plus,
  RotateCcw,
  Send,
  ShieldAlert,
  ShieldCheck,
  X,
} from "lucide-react";
import { useEffect, useId, useState, type FormEvent } from "react";

import {
  extractErrorMessage,
  formatDeKind,
  formatDeString,
  isValidPeerAddress,
  type DiscoveredPeer,
  type FirewallStatus,
} from "../api/tauri";
import { useI18n } from "../i18n";
import { useWizardStore } from "../store/wizardStore";

type ActiveModal = "manual-ip" | "pending-online" | "rollback" | null;

function formatUnixDate(secs: number, locale: string): string {
  const date = new Date(secs * 1000);
  if (Number.isNaN(date.getTime())) {
    return String(secs);
  }
  return date.toLocaleString(locale === "ru" ? "ru-RU" : "en-US", {
    dateStyle: "medium",
    timeStyle: "short",
  });
}

function FirewallBlockedBanner({
  firewall,
}: {
  firewall: Extract<FirewallStatus, { status: "blocked" }>;
}) {
  const { t } = useI18n();
  const [copied, setCopied] = useState(false);

  const handleCopy = async (): Promise<void> => {
    try {
      await navigator.clipboard?.writeText(firewall.fix_command);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  };

  return (
    <div className="alert alert-warning" role="alert">
      <div className="alert-header">
        <div className="alert-title-row">
          <ShieldAlert size={18} aria-hidden="true" />
          <span>{t("firewall.blocked.title", { backend: firewall.backend })}</span>
        </div>
      </div>
      <p className="alert-desc">{t("firewall.blocked.desc")}</p>
      <div className="port-list">
        {firewall.missing_ports.map((port) => (
          <span key={port} className="badge badge-warning mono tabular">
            {port}
          </span>
        ))}
      </div>
      <div className="code-copy-box">
        <code>{firewall.fix_command}</code>
        <button
          type="button"
          className="btn btn-secondary btn-sm"
          onClick={() => void handleCopy()}
        >
          {copied ? (
            <>
              <Check size={14} aria-hidden="true" />
              {t("common.copied")}
            </>
          ) : (
            <>
              <Copy size={14} aria-hidden="true" />
              {t("common.copy")}
            </>
          )}
        </button>
      </div>
    </div>
  );
}

function ManualIpModal({ onClose }: { onClose: () => void }) {
  const { t } = useI18n();
  const { connectManualIp } = useWizardStore();
  const titleId = useId();
  const inputId = useId();
  const [value, setValue] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const valid = isValidPeerAddress(value);

  useEffect(() => {
    const onKeyDown = (ev: KeyboardEvent): void => {
      if (ev.key === "Escape") {
        onClose();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [onClose]);

  const handleSubmit = async (ev: FormEvent<HTMLFormElement>): Promise<void> => {
    ev.preventDefault();
    if (!valid || submitting) {
      return;
    }
    setSubmitting(true);
    setError(null);
    try {
      await connectManualIp(value);
      onClose();
    } catch (err: unknown) {
      setError(extractErrorMessage(err));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      className="modal-backdrop"
      role="presentation"
      onClick={(ev) => {
        if (ev.target === ev.currentTarget) {
          onClose();
        }
      }}
    >
      <div
        className="modal-card"
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
      >
        <div className="modal-header">
          <h2 id={titleId}>{t("manual.title")}</h2>
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            onClick={onClose}
            aria-label={t("common.close")}
          >
            <X size={16} aria-hidden="true" />
          </button>
        </div>
        <p className="alert-desc">{t("manual.desc")}</p>
        <form onSubmit={(ev) => void handleSubmit(ev)} className="modal-list">
          <label className="field-label" htmlFor={inputId}>
            {t("manual.label")}
            <input
              id={inputId}
              className="text-input mono"
              type="text"
              autoFocus
              value={value}
              placeholder={t("manual.placeholder")}
              onChange={(ev) => setValue(ev.target.value)}
            />
          </label>
          {value.trim().length > 0 && !valid && (
            <p className="field-hint is-error">{t("manual.invalid")}</p>
          )}
          {error !== null && <p className="field-hint is-error">{error}</p>}
          <div className="action-row">
            <button type="button" className="btn btn-secondary" onClick={onClose}>
              {t("common.cancel")}
            </button>
            <button
              type="submit"
              className="btn btn-primary"
              disabled={!valid || submitting}
            >
              {submitting ? (
                <LoaderCircle size={16} className="spinner" aria-hidden="true" />
              ) : (
                <Network size={16} aria-hidden="true" />
              )}
              {t("manual.submit")}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

function PendingOnlineModal({ onClose }: { onClose: () => void }) {
  const { locale, t } = useI18n();
  const { initialState, resumeOnlineSession, resumeOnlineResult, clearResumeOnlineResult } =
    useWizardStore();
  const titleId = useId();
  const [busyId, setBusyId] = useState<string | null>(null);

  useEffect(() => {
    const onKeyDown = (ev: KeyboardEvent): void => {
      if (ev.key === "Escape") {
        clearResumeOnlineResult();
        onClose();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [clearResumeOnlineResult, onClose]);

  const handleClose = (): void => {
    clearResumeOnlineResult();
    onClose();
  };

  const handleRun = async (sessionId: string): Promise<void> => {
    setBusyId(sessionId);
    try {
      await resumeOnlineSession(sessionId);
    } finally {
      setBusyId(null);
    }
  };

  const sessions = initialState?.pending_online ?? [];

  return (
    <div
      className="modal-backdrop"
      role="presentation"
      onClick={(ev) => {
        if (ev.target === ev.currentTarget) {
          handleClose();
        }
      }}
    >
      <div
        className="modal-card"
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
      >
        <div className="modal-header">
          <h2 id={titleId}>{t("pendingModal.title")}</h2>
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            onClick={handleClose}
            aria-label={t("common.close")}
          >
            <X size={16} aria-hidden="true" />
          </button>
        </div>

        <div className="modal-list">
          {sessions.map((item) => (
            <div key={item.session_id} className="session-row">
              <div className="session-row-top">
                <strong className="mono">{item.session_id}</strong>
                <span className="badge tabular">
                  {t("pendingModal.flatpaks", { count: item.flatpaks.length })}
                </span>
              </div>
              <span className="field-hint">
                {formatUnixDate(item.created_at_secs, locale)}
              </span>
              <div className="session-row-actions">
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  disabled={busyId !== null}
                  onClick={() => void handleRun(item.session_id)}
                >
                  {busyId === item.session_id ? (
                    <>
                      <LoaderCircle size={14} className="spinner" aria-hidden="true" />
                      {t("pendingModal.running")}
                    </>
                  ) : (
                    t("pendingModal.run")
                  )}
                </button>
              </div>
            </div>
          ))}
        </div>

        {resumeOnlineResult !== null && (
          <div
            className={`alert ${resumeOnlineResult.completed ? "alert-success" : "alert-warning"}`}
          >
            <p className="alert-desc">
              {resumeOnlineResult.completed
                ? t("pendingModal.completed")
                : t("pendingModal.partial")}
            </p>
            <pre className="log-box">{resumeOnlineResult.logs.join("\n")}</pre>
          </div>
        )}

        <div className="action-row">
          <span />
          <button type="button" className="btn btn-secondary" onClick={handleClose}>
            {t("common.close")}
          </button>
        </div>
      </div>
    </div>
  );
}

function RollbackModal({ onClose }: { onClose: () => void }) {
  const { locale, t } = useI18n();
  const { initialState, rollbackSession, rollbackResult, clearRollbackResult } =
    useWizardStore();
  const titleId = useId();
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    const onKeyDown = (ev: KeyboardEvent): void => {
      if (ev.key === "Escape") {
        clearRollbackResult();
        onClose();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [clearRollbackResult, onClose]);

  const handleClose = (): void => {
    clearRollbackResult();
    onClose();
  };

  const handleRollback = async (sessionId: string, dryRun: boolean): Promise<void> => {
    const key = `${sessionId}:${String(dryRun)}`;
    setBusyKey(key);
    try {
      await rollbackSession(sessionId, dryRun);
    } finally {
      setBusyKey(null);
    }
  };

  const handleCopyCommand = async (cmd: string): Promise<void> => {
    try {
      await navigator.clipboard?.writeText(cmd);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  };

  const transactions = initialState?.transactions ?? [];

  return (
    <div
      className="modal-backdrop"
      role="presentation"
      onClick={(ev) => {
        if (ev.target === ev.currentTarget) {
          handleClose();
        }
      }}
    >
      <div
        className="modal-card"
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
      >
        <div className="modal-header">
          <h2 id={titleId}>{t("rollbackModal.title")}</h2>
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            onClick={handleClose}
            aria-label={t("common.close")}
          >
            <X size={16} aria-hidden="true" />
          </button>
        </div>

        <div className="modal-list">
          {transactions.map((tx) => {
            const dryKey = `${tx.session_id}:true`;
            const execKey = `${tx.session_id}:false`;
            return (
              <div key={tx.session_id} className="session-row">
                <div className="session-row-top">
                  <strong className="mono">{tx.session_id}</strong>
                  <span className="field-hint">
                    {formatUnixDate(tx.created_at_secs, locale)}
                  </span>
                </div>
                <div className="port-list">
                  <span className="badge tabular">
                    {t("rollbackModal.backups", { count: tx.backup_count })}
                  </span>
                  <span className="badge tabular">
                    {t("rollbackModal.flatpaks", {
                      count: tx.installed_flatpak_count,
                    })}
                  </span>
                </div>
                <div className="session-row-actions">
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    disabled={busyKey !== null}
                    onClick={() => void handleRollback(tx.session_id, true)}
                  >
                    {busyKey === dryKey
                      ? t("rollbackModal.running")
                      : t("rollbackModal.dryRun")}
                  </button>
                  <button
                    type="button"
                    className="btn btn-danger btn-sm"
                    disabled={busyKey !== null}
                    onClick={() => void handleRollback(tx.session_id, false)}
                  >
                    {busyKey === execKey
                      ? t("rollbackModal.running")
                      : t("rollbackModal.execute")}
                  </button>
                </div>
              </div>
            );
          })}
        </div>

        {rollbackResult !== null && (
          <div
            className={`alert ${
              rollbackResult.manual_command !== null || rollbackResult.system_error !== null
                ? "alert-warning"
                : "alert-success"
            }`}
          >
            <div className="port-list">
              <span className="badge tabular">
                {t("rollbackModal.restored", {
                  count: rollbackResult.user_report.restored_files.length,
                })}
              </span>
              <span className="badge tabular">
                {t("rollbackModal.removed", {
                  count: rollbackResult.user_report.removed_files.length,
                })}
              </span>
            </div>
            {rollbackResult.system_error !== null && (
              <p className="field-hint is-error">{rollbackResult.system_error}</p>
            )}
            {rollbackResult.manual_command !== null && (
              <>
                <p className="alert-desc">{t("rollbackModal.manualHint")}</p>
                <div className="code-copy-box">
                  <code>{rollbackResult.manual_command}</code>
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    onClick={() =>
                      void handleCopyCommand(rollbackResult.manual_command ?? "")
                    }
                  >
                    {copied ? <Check size={14} /> : <Copy size={14} />}
                    {copied ? t("common.copied") : t("common.copy")}
                  </button>
                </div>
              </>
            )}
          </div>
        )}

        <div className="action-row">
          <span />
          <button type="button" className="btn btn-secondary" onClick={handleClose}>
            {t("common.close")}
          </button>
        </div>
      </div>
    </div>
  );
}

function PeerCard({
  peer,
  onSelect,
}: {
  peer: DiscoveredPeer;
  onSelect: (peer: DiscoveredPeer) => void;
}) {
  const { t } = useI18n();
  const sourceKey =
    peer.source === "mdns"
      ? "discovery.source.mdns"
      : peer.source === "udp_broadcast"
        ? "discovery.source.udp_broadcast"
        : "discovery.source.manual";

  return (
    <button
      type="button"
      className="peer-card"
      onClick={() => onSelect(peer)}
    >
      <div className="peer-card-top">
        <span className="peer-hostname">{peer.hostname}</span>
        <span className="badge badge-accent">{t(sourceKey)}</span>
      </div>
      <dl className="peer-meta">
        <dt>{t("discovery.peer.addr")}</dt>
        <dd className="mono tabular">{peer.addr}</dd>
        <dt>{t("discovery.peer.distro")}</dt>
        <dd>{peer.distro}</dd>
        <dt>{t("discovery.peer.de")}</dt>
        <dd>{formatDeString(peer.de)}</dd>
        <dt>{t("discovery.peer.free")}</dt>
        <dd className="tabular">{t("common.freeGb", { size: peer.free_gb })}</dd>
      </dl>
    </button>
  );
}

export function RoleDiscoveryScreen() {
  const { t } = useI18n();
  const {
    role,
    initialState,
    peers,
    interruptedSessionId,
    selectRole,
    selectPeerAndPair,
    startPairing,
    resumeInterruptedSession,
    pairingPending,
  } = useWizardStore();

  const [activeModal, setActiveModal] = useState<ActiveModal>(null);

  const pendingOnlineCount = initialState?.pending_online.length ?? 0;
  const transactionsCount = initialState?.transactions.length ?? 0;
  const hasRecoveryActions =
    interruptedSessionId !== null || pendingOnlineCount > 0 || transactionsCount > 0;

  const firewall = initialState?.firewall ?? null;
  const firewallLabel =
    firewall === null
      ? t("host.firewall.unknown")
      : firewall.status === "open"
        ? t("host.firewall.open")
        : firewall.status === "blocked"
          ? t("host.firewall.blocked")
          : t("host.firewall.unknown");

  return (
    <section className="screen">
      <div className="screen-heading">
        <h1>{t("role.title")}</h1>
        <p>{t("role.subtitle")}</p>
      </div>

      {initialState !== null && (
        <div className="host-strip">
          <span className="host-chip">
            <Laptop size={15} aria-hidden="true" />
            {t("host.hostname")}: <strong className="mono">{initialState.profile.hostname}</strong>
          </span>
          <span className="host-chip">
            {t("host.distro")}: <strong>{initialState.profile.distro_id}</strong>
          </span>
          <span className="host-chip">
            {t("host.de")}: <strong>{formatDeKind(initialState.profile.de)}</strong>
          </span>
          <span className="host-chip">
            <HardDrive size={15} aria-hidden="true" />
            <strong className="tabular">
              {t("common.freeGb", {
                size: Math.round(initialState.profile.free_bytes / (1024 * 1024 * 1024)),
              })}
            </strong>
          </span>
          <span
            className={`badge ${
              firewall?.status === "open"
                ? "badge-success"
                : firewall?.status === "blocked"
                  ? "badge-warning"
                  : ""
            }`}
          >
            {firewall?.status === "open" ? (
              <ShieldCheck size={13} aria-hidden="true" />
            ) : firewall?.status === "blocked" ? (
              <ShieldAlert size={13} aria-hidden="true" />
            ) : null}
            {t("host.firewall")}: {firewallLabel}
          </span>
        </div>
      )}

      {hasRecoveryActions && (
        <div className="recovery-grid">
          {interruptedSessionId !== null && (
            <button
              type="button"
              className="recovery-card is-neutral"
              onClick={() => void resumeInterruptedSession()}
            >
              <span className="recovery-icon">
                <ArrowRight size={18} aria-hidden="true" />
              </span>
              <span className="recovery-body">
                <span className="recovery-title">{t("recovery.interrupted.title")}</span>
                <span className="recovery-desc">
                  {t("recovery.interrupted.desc", { sessionId: interruptedSessionId })}
                </span>
              </span>
            </button>
          )}

          {pendingOnlineCount > 0 && (
            <button
              type="button"
              className="recovery-card"
              onClick={() => setActiveModal("pending-online")}
            >
              <span className="recovery-icon">
                <CloudDownload size={18} aria-hidden="true" />
              </span>
              <span className="recovery-body">
                <span className="recovery-title">{t("recovery.pending.title")}</span>
                <span className="recovery-desc">
                  {t("recovery.pending.desc", { count: pendingOnlineCount })}
                </span>
              </span>
            </button>
          )}

          {transactionsCount > 0 && (
            <button
              type="button"
              className="recovery-card"
              onClick={() => setActiveModal("rollback")}
            >
              <span className="recovery-icon">
                <RotateCcw size={18} aria-hidden="true" />
              </span>
              <span className="recovery-body">
                <span className="recovery-title">{t("recovery.rollback.title")}</span>
                <span className="recovery-desc">
                  {t("recovery.rollback.desc", { count: transactionsCount })}
                </span>
              </span>
            </button>
          )}
        </div>
      )}

      <div className="role-grid">
        <button
          type="button"
          className={`role-card ${role === "sender" ? "is-selected" : ""}`}
          aria-pressed={role === "sender"}
          onClick={() => void selectRole("sender")}
        >
          <span className="role-card-icon">
            <Send size={22} aria-hidden="true" />
          </span>
          <span className="role-card-title">{t("role.sender.title")}</span>
          <span className="role-card-desc">{t("role.sender.desc")}</span>
        </button>

        <button
          type="button"
          className={`role-card ${role === "receiver" ? "is-selected" : ""}`}
          aria-pressed={role === "receiver"}
          onClick={() => void selectRole("receiver")}
        >
          <span className="role-card-icon">
            <MonitorDown size={22} aria-hidden="true" />
          </span>
          <span className="role-card-title">{t("role.receiver.title")}</span>
          <span className="role-card-desc">{t("role.receiver.desc")}</span>
        </button>
      </div>

      {role === "receiver" && firewall?.status === "blocked" && (
        <FirewallBlockedBanner firewall={firewall} />
      )}

      {role === "receiver" && (
        <div className="panel">
          <div className="panel-header">
            <h2 className="panel-title">
              <span className="pulse-dot" aria-hidden="true" />
              {t("receiver.ready.title")}
            </h2>
            <button
              type="button"
              className="btn btn-primary"
              disabled={pairingPending}
              onClick={() => void startPairing("receiver", null)}
            >
              {pairingPending ? (
                <LoaderCircle size={16} className="spinner" aria-hidden="true" />
              ) : (
                <ArrowRight size={16} aria-hidden="true" />
              )}
              {t("receiver.showPin")}
            </button>
          </div>
          <p className="alert-desc">{t("receiver.ready.desc")}</p>
          {firewall?.status === "unknown" && (
            <div className="alert alert-warning">
              <div className="alert-title-row">
                <AlertTriangle size={16} aria-hidden="true" />
                <span>{t("receiver.firewall.unknownHint")}</span>
              </div>
            </div>
          )}
        </div>
      )}

      {role === "sender" && (
        <div className="panel">
          <div className="panel-header">
            <h2 className="panel-title">
              <span className="pulse-dot" aria-hidden="true" />
              {t("discovery.title")}
            </h2>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={() => setActiveModal("manual-ip")}
            >
              <Plus size={15} aria-hidden="true" />
              {t("discovery.manualButton")}
            </button>
          </div>

          {peers.length === 0 ? (
            <div className="empty-state">
              <LoaderCircle size={24} className="spinner" aria-hidden="true" />
              <strong>{t("discovery.scanning")}</strong>
              <span>{t("discovery.scanningHint")}</span>
            </div>
          ) : (
            <div className="peer-grid">
              {peers.map((peer) => (
                <PeerCard
                  key={peer.instance_id}
                  peer={peer}
                  onSelect={(picked) => void selectPeerAndPair(picked)}
                />
              ))}
            </div>
          )}
        </div>
      )}

      {activeModal === "manual-ip" && (
        <ManualIpModal onClose={() => setActiveModal(null)} />
      )}
      {activeModal === "pending-online" && (
        <PendingOnlineModal onClose={() => setActiveModal(null)} />
      )}
      {activeModal === "rollback" && (
        <RollbackModal onClose={() => setActiveModal(null)} />
      )}
    </section>
  );
}
