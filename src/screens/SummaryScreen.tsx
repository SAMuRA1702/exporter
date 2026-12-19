import {
  AlertTriangle,
  CheckCircle2,
  CloudOff,
  KeyRound,
  LoaderCircle,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  Terminal,
  XCircle,
} from "lucide-react";
import { useState } from "react";

import {
  countSystemOps,
  formatBytes,
  hasSystemOpsPayload,
} from "../api/tauri";
import { CopyButton } from "../components/CopyButton";
import { useI18n } from "../i18n";
import { useWizardStore } from "../store/wizardStore";

export function SummaryScreen() {
  const { t } = useI18n();
  const {
    role,
    initialState,
    migrationPlan,
    transferDone,
    systemLayerResult,
    rollbackResult,
    rollbackSession,
    resetWizard,
  } = useWizardStore();

  const [rollbackBusy, setRollbackBusy] = useState<"dry" | "full" | null>(null);

  const sessionId =
    transferDone?.session_id ?? migrationPlan?.session_id ?? "";
  const summary = transferDone?.summary ?? null;
  const succeeded = transferDone?.success === true;
  const queuedOnline = transferDone?.queued_online === true;
  const hasSystemOps =
    migrationPlan !== null && hasSystemOpsPayload(migrationPlan.system_ops);
  const deferredOnlineCount =
    queuedOnline && migrationPlan !== null
      ? migrationPlan.flatpaks.length + countSystemOps(migrationPlan.system_ops)
      : 0;

  const backupPathHint =
    sessionId.length > 0 ? `~/.linmove-backup/${sessionId}` : "~/.linmove-backup";
  const ttyRollbackCommand =
    sessionId.length > 0
      ? `linmove rollback --session ${sessionId}`
      : "linmove rollback --session <session_id>";
  const resumeOnlineCommand =
    sessionId.length > 0
      ? `linmove resume-online --session ${sessionId}`
      : "linmove resume-online --session <session_id>";
  const appimageRollbackPath =
    transferDone?.rollback_script_path ?? "~/linmove-rollback.sh";

  const systemCheckStatus: "ok" | "warn" | "muted" = queuedOnline
    ? "warn"
    : systemLayerResult?.applied
      ? "ok"
      : systemLayerResult?.mode === "generated_script"
        ? "warn"
        : hasSystemOps
          ? "warn"
          : "ok";

  const systemCheckDesc = queuedOnline
    ? t("summary.check.system.deferred")
    : systemLayerResult?.applied
      ? t("summary.check.system.applied")
      : systemLayerResult?.mode === "generated_script"
        ? t("summary.check.system.script")
        : hasSystemOps
          ? t("summary.check.system.pending")
          : t("summary.check.system.none");

  const handleRollback = async (dryRun: boolean): Promise<void> => {
    if (sessionId.length === 0 || rollbackBusy !== null) {
      return;
    }
    setRollbackBusy(dryRun ? "dry" : "full");
    try {
      await rollbackSession(sessionId, dryRun);
    } catch {
      // Error banner is already populated by wizardStore.rollbackSession.
    } finally {
      setRollbackBusy(null);
    }
  };

  return (
    <section className="screen" data-testid="summary-screen">
      <div className="screen-heading">
        <h1>{succeeded ? t("summary.title") : t("summary.titleFailed")}</h1>
        <p>{t("summary.subtitle")}</p>
      </div>

      {!succeeded && transferDone?.error !== null && transferDone !== null && (
        <div className="alert alert-danger" role="alert">
          <div className="alert-title-row">
            <XCircle size={18} aria-hidden="true" />
            <span>{transferDone.error}</span>
          </div>
        </div>
      )}

      {queuedOnline && (
        <div
          className="alert alert-warning"
          role="status"
          data-testid="offline-deferred-banner"
        >
          <div className="alert-title-row">
            <CloudOff size={18} aria-hidden="true" />
            <span>{t("summary.offline.title")}</span>
          </div>
          <p className="alert-desc">{t("summary.offline.desc")}</p>
          <div className="code-copy-box">
            <code>{resumeOnlineCommand}</code>
            <CopyButton text={resumeOnlineCommand} />
          </div>
        </div>
      )}

      {/* Counters */}
      <div className="stats-grid">
        <div className="summary-kv">
          <span className="summary-kv-label">{t("summary.counters.files")}</span>
          <span className="summary-kv-value tabular">
            {summary?.files_transferred ?? 0}
          </span>
        </div>
        <div className="summary-kv">
          <span className="summary-kv-label">{t("summary.counters.bytes")}</span>
          <span className="summary-kv-value tabular">
            {formatBytes(summary?.bytes_transferred ?? 0)}
          </span>
        </div>
        <div className="summary-kv">
          <span className="summary-kv-label">
            {t("summary.counters.resumed")}
          </span>
          <span className="summary-kv-value tabular">
            {summary?.files_skipped_resumed ?? 0}
          </span>
        </div>
        <div className="summary-kv">
          <span className="summary-kv-label">
            {t("summary.counters.deferred")}
          </span>
          <span className="summary-kv-value tabular">{deferredOnlineCount}</span>
        </div>
      </div>

      {/* Transaction ID & backup path */}
      <div className="panel">
        <div className="plan-subsection">
          <span className="summary-kv-label">
            {t("summary.meta.sessionId")}
          </span>
          <div className="code-copy-box">
            <code data-testid="summary-session-id">
              {sessionId || "—"}
            </code>
            {sessionId.length > 0 && <CopyButton text={sessionId} />}
          </div>
        </div>
        <div className="plan-subsection">
          <span className="summary-kv-label">
            {t("summary.meta.backupPath")}
          </span>
          <div className="muted-box mono">{backupPathHint}</div>
        </div>
      </div>

      {/* Verification checklist */}
      <div className="panel">
        <h2 className="panel-title">
          <ShieldCheck size={18} aria-hidden="true" />
          {t("summary.checklist.title")}
        </h2>
        <ul className="checklist">
          <li className="checklist-item">
            {succeeded ? (
              <CheckCircle2
                size={18}
                className="checklist-icon is-ok"
                aria-hidden="true"
              />
            ) : (
              <XCircle
                size={18}
                className="checklist-icon is-err"
                aria-hidden="true"
              />
            )}
            <span className="checklist-body">
              <span className="checklist-title">
                {t("summary.check.blake3.title")}
              </span>
              <span className="checklist-desc">
                {succeeded
                  ? t("summary.check.blake3.ok")
                  : t("summary.check.blake3.err")}
              </span>
            </span>
          </li>

          <li className="checklist-item">
            {succeeded ? (
              <CheckCircle2
                size={18}
                className="checklist-icon is-ok"
                aria-hidden="true"
              />
            ) : (
              <AlertTriangle
                size={18}
                className="checklist-icon is-muted"
                aria-hidden="true"
              />
            )}
            <span className="checklist-body">
              <span className="checklist-title">
                {t("summary.check.perms.title")}
              </span>
              <span className="checklist-desc">
                {succeeded
                  ? role === "receiver"
                    ? t("summary.check.perms.okReceiver")
                    : t("summary.check.perms.okSender")
                  : t("summary.check.perms.pending")}
              </span>
            </span>
          </li>

          <li className="checklist-item">
            {systemCheckStatus === "ok" ? (
              <CheckCircle2
                size={18}
                className="checklist-icon is-ok"
                aria-hidden="true"
              />
            ) : (
              <AlertTriangle
                size={18}
                className="checklist-icon is-warn"
                aria-hidden="true"
              />
            )}
            <span className="checklist-body">
              <span className="checklist-title">
                {t("summary.check.system.title")}
              </span>
              <span className="checklist-desc">{systemCheckDesc}</span>
            </span>
          </li>

          {transferDone !== null && transferDone.keyring_entries > 0 && (
            <li className="checklist-item">
              <KeyRound
                size={18}
                className="checklist-icon is-ok"
                aria-hidden="true"
              />
              <span className="checklist-body">
                <span className="checklist-title">
                  {t("summary.check.keyring.title")}
                </span>
                <span className="checklist-desc tabular">
                  {t("summary.check.keyring.ok", {
                    count: transferDone.keyring_entries,
                  })}
                </span>
              </span>
            </li>
          )}
        </ul>
      </div>

      {/* Rollback section */}
      <div className="panel">
        <div className="panel-header">
          <h2 className="panel-title">
            <RotateCcw size={18} aria-hidden="true" />
            {t("summary.rollback.title")}
          </h2>
        </div>
        <p className="alert-desc">{t("summary.rollback.desc")}</p>
        <div className="session-row-actions">
          <button
            type="button"
            className="btn btn-danger"
            disabled={sessionId.length === 0 || rollbackBusy !== null}
            onClick={() => void handleRollback(false)}
          >
            {rollbackBusy === "full" ? (
              <LoaderCircle size={16} className="spinner" aria-hidden="true" />
            ) : (
              <RotateCcw size={16} aria-hidden="true" />
            )}
            {rollbackBusy === "full"
              ? t("summary.rollback.running")
              : t("summary.rollback.button")}
          </button>
          <button
            type="button"
            className="btn btn-secondary"
            disabled={sessionId.length === 0 || rollbackBusy !== null}
            onClick={() => void handleRollback(true)}
          >
            {rollbackBusy === "dry" && (
              <LoaderCircle size={16} className="spinner" aria-hidden="true" />
            )}
            {t("summary.rollback.dryRun")}
          </button>
        </div>

        {rollbackResult !== null && (
          <div
            className={`alert ${
              rollbackResult.manual_command !== null ||
              rollbackResult.system_error !== null
                ? "alert-warning"
                : "alert-success"
            }`}
            data-testid="summary-rollback-result"
          >
            <div className="port-list">
              <span className="badge tabular">
                {t("summary.rollback.restored", {
                  count: rollbackResult.user_report.restored_files.length,
                })}
              </span>
              <span className="badge tabular">
                {t("summary.rollback.removed", {
                  count: rollbackResult.user_report.removed_files.length,
                })}
              </span>
              <span className="badge tabular">
                {t("summary.rollback.skipped", {
                  count: rollbackResult.user_report.skipped_missing_files.length,
                })}
              </span>
              {rollbackResult.user_report.uninstalled_flatpaks.length > 0 && (
                <span className="badge tabular">
                  {t("summary.rollback.flatpaks", {
                    count:
                      rollbackResult.user_report.uninstalled_flatpaks.length,
                  })}
                </span>
              )}
              {rollbackResult.user_report.dconf_restored && (
                <span className="badge badge-success">
                  {t("summary.rollback.dconf")}
                </span>
              )}
              <span
                className={`badge ${
                  rollbackResult.system_rolled_back
                    ? "badge-success"
                    : "badge-warning"
                }`}
              >
                {rollbackResult.system_rolled_back
                  ? t("summary.rollback.systemDone")
                  : t("summary.rollback.systemPending")}
              </span>
            </div>

            {rollbackResult.user_report.warnings.map((warning) => (
              <p key={warning} className="alert-desc">
                {warning}
              </p>
            ))}

            {rollbackResult.system_error !== null && (
              <p className="field-hint is-error">
                {rollbackResult.system_error}
              </p>
            )}

            {rollbackResult.rollback_script_path !== null && (
              <p className="alert-desc mono">
                {t("summary.rollback.scriptPath", {
                  path: rollbackResult.rollback_script_path,
                })}
              </p>
            )}

            {rollbackResult.manual_command !== null && (
              <>
                <p className="alert-desc">{t("summary.rollback.manualHint")}</p>
                <div className="code-copy-box">
                  <code>{rollbackResult.manual_command}</code>
                  <CopyButton text={rollbackResult.manual_command} />
                </div>
              </>
            )}
          </div>
        )}
      </div>

      {/* Headless TTY reminder */}
      <div className="panel">
        <h2 className="panel-title">
          <Terminal size={18} aria-hidden="true" />
          {t("summary.tty.title")}
        </h2>
        <p className="alert-desc">{t("summary.tty.desc")}</p>
        <div className="code-copy-box">
          <code>{ttyRollbackCommand}</code>
          <CopyButton text={ttyRollbackCommand} />
        </div>
        {(initialState?.is_appimage ||
          transferDone?.rollback_script_path !== null) && (
          <p className="alert-desc">
            {t("summary.tty.appimageNote", { path: appimageRollbackPath })}
          </p>
        )}
        <p className="field-hint">{t("summary.tty.relogin")}</p>
      </div>

      <div className="action-row">
        <span />
        <button
          type="button"
          className="btn btn-primary"
          onClick={resetWizard}
        >
          <RefreshCw size={16} aria-hidden="true" />
          {t("summary.newMigration")}
        </button>
      </div>
    </section>
  );
}
