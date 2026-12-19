import {
  ArrowLeft,
  Clock,
  KeyRound,
  LoaderCircle,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { useEffect, useId, useState, type FormEvent } from "react";

import { formatCountdown, isValidPin, type PairingStatusKind } from "../api/tauri";
import { useI18n, type TranslationKey } from "../i18n";
import { useWizardStore } from "../store/wizardStore";

const STATUS_LABEL_KEY: Record<PairingStatusKind, TranslationKey> = {
  awaiting_peer: "pairing.status.awaiting_peer",
  awaiting_pin: "pairing.status.awaiting_pin",
  retry_required: "pairing.status.retry_required",
  pin_rotated: "pairing.status.pin_rotated",
  rate_limited: "pairing.status.rate_limited",
  paired: "pairing.status.paired",
  failed: "pairing.status.failed",
};

function statusBadgeClass(status: PairingStatusKind): string {
  if (status === "paired") {
    return "badge badge-success";
  }
  if (status === "failed" || status === "rate_limited") {
    return "badge badge-danger";
  }
  if (status === "retry_required" || status === "pin_rotated") {
    return "badge badge-warning";
  }
  return "badge badge-accent";
}

function ReceiverPairingView() {
  const { t } = useI18n();
  const { pairingStatus, pairingPending, startPairing, setStep } = useWizardStore();
  const [secondsLeft, setSecondsLeft] = useState<number>(
    pairingStatus?.expires_in_secs ?? 300,
  );

  useEffect(() => {
    setSecondsLeft(pairingStatus?.expires_in_secs ?? 300);
  }, [pairingStatus?.pin, pairingStatus?.expires_in_secs]);

  useEffect(() => {
    if (pairingStatus?.status === "paired" || secondsLeft <= 0) {
      return;
    }
    const id = window.setInterval(() => {
      setSecondsLeft((prev) => (prev > 0 ? prev - 1 : 0));
    }, 1000);
    return () => window.clearInterval(id);
  }, [pairingStatus?.status, secondsLeft]);

  const status = pairingStatus?.status ?? "awaiting_peer";
  const attempts = pairingStatus?.remaining_attempts ?? 5;

  return (
    <div className="panel pairing-layout">
      <span className={statusBadgeClass(status)}>
        {status === "paired" ? (
          <ShieldCheck size={14} aria-hidden="true" />
        ) : status === "failed" || status === "rate_limited" ? (
          <ShieldAlert size={14} aria-hidden="true" />
        ) : (
          <KeyRound size={14} aria-hidden="true" />
        )}
        {t(STATUS_LABEL_KEY[status])}
      </span>

      <div className="screen-heading">
        <h1>{t("pairing.receiver.title")}</h1>
        <p>{t("pairing.receiver.subtitle")}</p>
      </div>

      <div className="pin-display" data-testid="pairing-pin">
        {pairingStatus?.pin ?? "------"}
      </div>

      <div className="pin-meta-row">
        <span className="badge tabular">
          <Clock size={13} aria-hidden="true" />
          {t("pairing.ttl")}: <strong>{formatCountdown(secondsLeft)}</strong>
        </span>
        <span className="badge tabular">
          {t("pairing.attempts")}:{" "}
          <strong data-testid="remaining-attempts">{attempts}</strong>
        </span>
      </div>

      {pairingStatus?.message && <p className="field-hint">{pairingStatus.message}</p>}

      <div className="action-row" style={{ width: "100%" }}>
        <button type="button" className="btn btn-secondary" onClick={() => setStep(1)}>
          <ArrowLeft size={16} aria-hidden="true" />
          {t("common.back")}
        </button>
        <button
          type="button"
          className="btn btn-secondary"
          disabled={pairingPending}
          onClick={() => void startPairing("receiver", null)}
        >
          <RefreshCw size={15} aria-hidden="true" />
          {t("pairing.regenerate")}
        </button>
      </div>
    </div>
  );
}

function SenderPairingView() {
  const { t } = useI18n();
  const { pairingStatus, pairingPending, selectedPeer, submitPin, setStep } =
    useWizardStore();
  const inputId = useId();
  const [pin, setPin] = useState("");

  const valid = isValidPin(pin);
  const status = pairingStatus?.status ?? "awaiting_pin";
  const peerLabel =
    selectedPeer?.hostname ??
    selectedPeer?.addr ??
    pairingStatus?.peer_hostname ??
    "—";

  const handleSubmit = async (ev: FormEvent<HTMLFormElement>): Promise<void> => {
    ev.preventDefault();
    if (!valid || pairingPending) {
      return;
    }
    await submitPin(pin);
  };

  return (
    <div className="panel pairing-layout">
      <span className={statusBadgeClass(status)}>
        {status === "paired" ? (
          <ShieldCheck size={14} aria-hidden="true" />
        ) : status === "retry_required" || status === "failed" || status === "rate_limited" ? (
          <ShieldAlert size={14} aria-hidden="true" />
        ) : (
          <KeyRound size={14} aria-hidden="true" />
        )}
        {t(STATUS_LABEL_KEY[status])}
      </span>

      <div className="screen-heading">
        <h1>{t("pairing.sender.title")}</h1>
        <p>{t("pairing.sender.subtitle", { peer: peerLabel })}</p>
      </div>

      <form className="pin-form" onSubmit={(ev) => void handleSubmit(ev)}>
        <label className="field-label" htmlFor={inputId}>
          {t("pairing.pin.label")}
          <input
            id={inputId}
            className="text-input pin-input"
            type="text"
            inputMode="numeric"
            autoComplete="one-time-code"
            autoFocus
            maxLength={6}
            placeholder="000000"
            value={pin}
            onChange={(ev) => setPin(ev.target.value)}
          />
        </label>

        {pin.length > 0 && !valid ? (
          <p className="field-hint is-error">{t("pairing.pin.invalid")}</p>
        ) : (
          <p className="field-hint">{t("pairing.pin.hint")}</p>
        )}

        {pairingStatus?.remaining_attempts !== null &&
          pairingStatus?.remaining_attempts !== undefined && (
            <span className="badge badge-warning tabular" style={{ alignSelf: "center" }}>
              {t("pairing.attempts")}:{" "}
              <strong data-testid="remaining-attempts">
                {pairingStatus.remaining_attempts}
              </strong>
            </span>
          )}

        {pairingStatus?.message &&
          (status === "retry_required" ||
            status === "pin_rotated" ||
            status === "rate_limited" ||
            status === "failed") && (
            <div className="alert alert-danger" role="alert">
              <p className="alert-desc">{pairingStatus.message}</p>
            </div>
          )}

        <button
          type="submit"
          className="btn btn-primary"
          disabled={!valid || pairingPending}
        >
          {pairingPending ? (
            <>
              <LoaderCircle size={16} className="spinner" aria-hidden="true" />
              {t("pairing.submitting")}
            </>
          ) : (
            t("pairing.submit")
          )}
        </button>
      </form>

      <div className="action-row" style={{ width: "100%" }}>
        <button type="button" className="btn btn-secondary" onClick={() => setStep(1)}>
          <ArrowLeft size={16} aria-hidden="true" />
          {t("common.back")}
        </button>
        <span />
      </div>
    </div>
  );
}

export function PairingScreen() {
  const { role } = useWizardStore();
  return (
    <section className="screen">
      {role === "receiver" ? <ReceiverPairingView /> : <SenderPairingView />}
    </section>
  );
}
