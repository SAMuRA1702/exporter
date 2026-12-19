import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  FileText,
  LoaderCircle,
  Pause,
  Play,
  Shield,
  Terminal,
  X,
} from "lucide-react";
import { useEffect, useId, useState } from "react";

import {
  extractErrorMessage,
  formatBytes,
  formatCountdown,
  hasSystemOpsPayload,
  type SystemLayerResult,
} from "../api/tauri";
import { CopyButton } from "../components/CopyButton";
import { useI18n } from "../i18n";
import { useWizardStore } from "../store/wizardStore";

const DEFAULT_APPLY_SCRIPT = "~/linmove-system-apply.sh";

function ScriptViewerModal({
  result,
  onClose,
}: {
  result: SystemLayerResult;
  onClose: () => void;
}) {
  const { t } = useI18n();
  const titleId = useId();
  const scriptPath = result.script_path ?? DEFAULT_APPLY_SCRIPT;
  const runCommand = `sudo bash ${scriptPath}`;

  useEffect(() => {
    const onKeyDown = (ev: KeyboardEvent): void => {
      if (ev.key === "Escape") {
        onClose();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [onClose]);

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
        className="modal-card is-wide"
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
      >
        <div className="modal-header">
          <h2 id={titleId}>{t("scriptModal.title")}</h2>
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            onClick={onClose}
            aria-label={t("common.close")}
          >
            <X size={16} aria-hidden="true" />
          </button>
        </div>

        <p className="alert-desc">{t("scriptModal.desc")}</p>

        <div className="muted-box">
          <span>{t("scriptModal.pathLabel")}: </span>
          <code className="mono">{scriptPath}</code>
        </div>

        <div className="code-copy-box">
          <code>{runCommand}</code>
          <CopyButton text={runCommand} />
        </div>

        <p className="field-hint">{result.message}</p>

        {result.warnings.length > 0 && (
          <div className="alert alert-warning">
            <div className="alert-title-row">
              <AlertTriangle size={16} aria-hidden="true" />
              <span>{t("scriptModal.warningsTitle")}</span>
            </div>
            <ul className="checklist">
              {result.warnings.map((warning) => (
                <li key={warning} className="alert-desc">
                  {warning}
                </li>
              ))}
            </ul>
          </div>
        )}

        <div className="action-row">
          <span />
          <button type="button" className="btn btn-secondary" onClick={onClose}>
            {t("common.close")}
          </button>
        </div>
      </div>
    </div>
  );
}

export function TransferScreen() {
  const { t } = useI18n();
  const {
    role,
    initialState,
    migrationPlan,
    transferProgress,
    transferLogs,
    transferDone,
    systemLayerResult,
    pauseTransfer,
    resumeTransfer,
    executeSystemLayer,
    setStep,
    setError,
  } = useWizardStore();

  const [paused, setPaused] = useState(false);
  const [toggleBusy, setToggleBusy] = useState(false);
  const [logsOpen, setLogsOpen] = useState(false);
  const [applyingSystem, setApplyingSystem] = useState(false);
  const [scriptModalOpen, setScriptModalOpen] = useState(false);
  const logsPanelId = useId();

  const bytesDone = transferProgress?.bytes_done ?? 0;
  const totalBytes = transferProgress?.total_bytes ?? 0;
  const filesDone = transferProgress?.files_done ?? 0;
  const totalFiles = transferProgress?.total_files ?? 0;
  const speedBps = transferProgress?.speed_bps ?? 0;

  const percent =
    transferDone?.success === true
      ? 100
      : totalBytes > 0
        ? Math.min(100, Math.round((bytesDone / totalBytes) * 100))
        : 0;

  const etaLabel =
    transferDone?.success === true
      ? "00:00"
      : !paused && speedBps > 0 && totalBytes > bytesDone
        ? formatCountdown(Math.ceil((totalBytes - bytesDone) / speedBps))
        : "—";

  const speedLabel = `${formatBytes(speedBps)}/s`;

  const receiverCanApplySystem =
    role === "receiver" &&
    transferDone?.success === true &&
    !transferDone.queued_online &&
    migrationPlan !== null &&
    hasSystemOpsPayload(migrationPlan.system_ops);

  const isScriptMode = initialState?.elevation_mode === "generated_script";

  const handlePauseResume = async (): Promise<void> => {
    if (toggleBusy || transferDone !== null) {
      return;
    }
    setToggleBusy(true);
    setError(null);
    try {
      if (paused) {
        await resumeTransfer();
        setPaused(false);
      } else {
        await pauseTransfer();
        setPaused(true);
      }
    } catch (err: unknown) {
      setError(extractErrorMessage(err));
    } finally {
      setToggleBusy(false);
    }
  };

  const handleExecuteSystemLayer = async (): Promise<void> => {
    if (migrationPlan === null || applyingSystem) {
      return;
    }
    setApplyingSystem(true);
    setError(null);
    try {
      const result = await executeSystemLayer(migrationPlan.system_ops);
      if (result.mode === "generated_script") {
        setScriptModalOpen(true);
      }
    } catch (err: unknown) {
      setError(extractErrorMessage(err));
    } finally {
      setApplyingSystem(false);
    }
  };

  const statusBadge =
    transferDone !== null
      ? transferDone.success
        ? { label: t("transfer.doneBadge"), cls: "badge-success" }
        : { label: t("transfer.failedBadge"), cls: "badge-danger" }
      : paused
        ? { label: t("transfer.pausedBadge"), cls: "badge-warning" }
        : { label: t("transfer.activeBadge"), cls: "badge-accent" };

  return (
    <section className="screen" data-testid="transfer-screen">
      <div className="screen-heading">
        <h1>{t("transfer.title")}</h1>
        <p>{t("transfer.subtitle")}</p>
      </div>

      <div className="progress-card">
        <div className="progress-header">
          <span className="progress-percent tabular">{percent}%</span>
          <span className={`badge ${statusBadge.cls}`}>{statusBadge.label}</span>
        </div>

        <div
          className="progress-track"
          role="progressbar"
          aria-valuemin={0}
          aria-valuemax={100}
          aria-valuenow={percent}
        >
          <div
            className={`progress-fill ${paused ? "is-paused" : ""}`}
            style={{ width: `${percent}%` }}
          />
        </div>

        <div className="stats-grid">
          <div className="summary-kv">
            <span className="summary-kv-label">{t("transfer.stat.speed")}</span>
            <span className="summary-kv-value tabular">{speedLabel}</span>
          </div>
          <div className="summary-kv">
            <span className="summary-kv-label">
              {t("transfer.stat.transferred")}
            </span>
            <span className="summary-kv-value tabular">
              {formatBytes(bytesDone)} / {formatBytes(totalBytes)}
            </span>
          </div>
          <div className="summary-kv">
            <span className="summary-kv-label">{t("transfer.stat.files")}</span>
            <span className="summary-kv-value tabular">
              {filesDone} / {totalFiles}
            </span>
          </div>
          <div className="summary-kv">
            <span className="summary-kv-label">{t("transfer.stat.eta")}</span>
            <span className="summary-kv-value tabular">{etaLabel}</span>
          </div>
        </div>

        <div className="current-path-box">
          <FileText size={15} aria-hidden="true" />
          <span className="field-hint">{t("transfer.currentPath")}:</span>
          <span
            className="current-path-text mono"
            title={transferProgress?.current_path ?? ""}
          >
            {transferProgress?.current_path || t("transfer.waiting")}
          </span>
        </div>

        <div className="action-row">
          <button
            type="button"
            className="btn btn-secondary"
            disabled={toggleBusy || transferDone !== null}
            onClick={() => void handlePauseResume()}
          >
            {paused ? (
              <>
                <Play size={16} aria-hidden="true" />
                {t("transfer.resume")}
              </>
            ) : (
              <>
                <Pause size={16} aria-hidden="true" />
                {t("transfer.pause")}
              </>
            )}
          </button>

          {transferDone !== null && (
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => setStep(5)}
            >
              {t("transfer.toSummary")}
              <ArrowRight size={16} aria-hidden="true" />
            </button>
          )}
        </div>
      </div>

      {receiverCanApplySystem && (
        <div className="panel" data-testid="system-layer-panel">
          <div className="panel-header">
            <h2 className="panel-title">
              <Shield size={18} aria-hidden="true" />
              {t("transfer.system.title")}
            </h2>
            {isScriptMode && (
              <span className="badge badge-warning">
                <Terminal size={12} aria-hidden="true" />
                AppImage / Script
              </span>
            )}
          </div>

          <p className="alert-desc">
            {isScriptMode
              ? t("transfer.system.descScript")
              : t("transfer.system.descPkexec")}
          </p>

          {systemLayerResult !== null && systemLayerResult.applied && (
            <div className="alert alert-success">
              <div className="alert-title-row">
                <CheckCircle2 size={16} aria-hidden="true" />
                <span>{t("transfer.system.applied")}</span>
              </div>
              <p className="alert-desc">{systemLayerResult.message}</p>
            </div>
          )}

          {systemLayerResult !== null &&
            systemLayerResult.warnings.length > 0 &&
            systemLayerResult.mode !== "generated_script" && (
              <div className="alert alert-warning">
                {systemLayerResult.warnings.map((warning) => (
                  <p key={warning} className="alert-desc">
                    {warning}
                  </p>
                ))}
              </div>
            )}

          <div className="session-row-actions">
            <button
              type="button"
              className="btn btn-primary"
              disabled={applyingSystem}
              onClick={() => void handleExecuteSystemLayer()}
            >
              {applyingSystem ? (
                <>
                  <LoaderCircle size={16} className="spinner" aria-hidden="true" />
                  {t("transfer.system.running")}
                </>
              ) : isScriptMode ? (
                <>
                  <Terminal size={16} aria-hidden="true" />
                  {t("transfer.system.generate")}
                </>
              ) : (
                <>
                  <Shield size={16} aria-hidden="true" />
                  {t("transfer.system.apply")}
                </>
              )}
            </button>

            {systemLayerResult !== null &&
              systemLayerResult.mode === "generated_script" && (
                <button
                  type="button"
                  className="btn btn-secondary"
                  onClick={() => setScriptModalOpen(true)}
                >
                  <Terminal size={16} aria-hidden="true" />
                  {t("transfer.system.openScript")}
                </button>
              )}
          </div>
        </div>
      )}

      {/* Expandable live log panel */}
      <div className="accordion-card">
        <button
          type="button"
          className="accordion-trigger"
          aria-expanded={logsOpen}
          aria-controls={logsPanelId}
          onClick={() => setLogsOpen((prev) => !prev)}
        >
          <span className="accordion-title-group">
            <span className="accordion-icon" aria-hidden="true">
              <Terminal size={17} />
            </span>
            <span className="accordion-title tabular">
              {t("transfer.logsToggle", { count: transferLogs.length })}
            </span>
          </span>
          {logsOpen ? (
            <ChevronDown size={18} aria-hidden="true" />
          ) : (
            <ChevronRight size={18} aria-hidden="true" />
          )}
        </button>

        {logsOpen && (
          <div id={logsPanelId} className="accordion-body">
            {transferLogs.length === 0 ? (
              <div className="muted-box">{t("transfer.logsEmpty")}</div>
            ) : (
              <pre className="log-box">
                {transferLogs.map((entry, idx) => (
                  <div
                    key={`${entry.timestamp_secs}-${idx}`}
                    className={
                      entry.level === "error"
                        ? "log-line-error"
                        : entry.level === "warn"
                          ? "log-line-warn"
                          : undefined
                    }
                  >
                    [{entry.level.toUpperCase()}] {entry.message}
                  </div>
                ))}
              </pre>
            )}
          </div>
        )}
      </div>

      {scriptModalOpen && systemLayerResult !== null && (
        <ScriptViewerModal
          result={systemLayerResult}
          onClose={() => setScriptModalOpen(false)}
        />
      )}
    </section>
  );
}
