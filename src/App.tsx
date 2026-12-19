import { AlertCircle, ArrowLeftRight, Check, LoaderCircle, X } from "lucide-react";

import type { LinmoveApi } from "./api/tauri";
import { I18nProvider, useI18n, type Locale, type TranslationKey } from "./i18n";
import { PairingScreen } from "./screens/PairingScreen";
import { PlanScreen } from "./screens/PlanScreen";
import { RoleDiscoveryScreen } from "./screens/RoleDiscoveryScreen";
import { SummaryScreen } from "./screens/SummaryScreen";
import { TransferScreen } from "./screens/TransferScreen";
import { WizardProvider, useWizardStore, type WizardStep } from "./store/wizardStore";

const STEP_ITEMS: readonly { step: WizardStep; labelKey: TranslationKey }[] = [
  { step: 1, labelKey: "step.1" },
  { step: 2, labelKey: "step.2" },
  { step: 3, labelKey: "step.3" },
  { step: 4, labelKey: "step.4" },
  { step: 5, labelKey: "step.5" },
];

function AppHeader() {
  const { locale, setLocale, t } = useI18n();
  const { step } = useWizardStore();

  return (
    <header className="app-header">
      <div className="brand">
        <span className="brand-mark" aria-hidden="true">
          <ArrowLeftRight size={18} />
        </span>
        <span>{t("app.name")}</span>
      </div>

      <nav aria-label="Wizard steps">
        <ol className="stepper">
          {STEP_ITEMS.map((item) => {
            const isActive = item.step === step;
            const isDone = item.step < step;
            return (
              <li
                key={item.step}
                className={`stepper-item ${isActive ? "is-active" : ""} ${
                  isDone ? "is-done" : ""
                }`}
                aria-current={isActive ? "step" : undefined}
              >
                <span className="stepper-num" aria-hidden="true">
                  {isDone ? <Check size={13} /> : item.step}
                </span>
                <span>{t(item.labelKey)}</span>
              </li>
            );
          })}
        </ol>
      </nav>

      <div className="locale-toggle" role="group" aria-label="Language">
        <button
          type="button"
          className="locale-btn"
          aria-pressed={locale === "ru"}
          onClick={() => setLocale("ru")}
        >
          RU
        </button>
        <button
          type="button"
          className="locale-btn"
          aria-pressed={locale === "en"}
          onClick={() => setLocale("en")}
        >
          EN
        </button>
      </div>
    </header>
  );
}

function WizardBody() {
  const { t } = useI18n();
  const { step, loadingInitial, initialState, errorBanner, setError } = useWizardStore();

  return (
    <main className="app-main">
      {errorBanner !== null && (
        <div className="alert alert-danger" role="alert">
          <div className="alert-header">
            <div className="alert-title-row">
              <AlertCircle size={18} aria-hidden="true" />
              <span>{errorBanner}</span>
            </div>
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={() => setError(null)}
              aria-label={t("app.error.dismiss")}
            >
              <X size={16} aria-hidden="true" />
            </button>
          </div>
        </div>
      )}

      {loadingInitial && initialState === null ? (
        <div className="panel empty-state">
          <LoaderCircle size={24} className="spinner" aria-hidden="true" />
          <span>{t("app.loading")}</span>
        </div>
      ) : (
        <>
          {step === 1 && <RoleDiscoveryScreen />}
          {step === 2 && <PairingScreen />}
          {step === 3 && <PlanScreen />}
          {step === 4 && <TransferScreen />}
          {step === 5 && <SummaryScreen />}
        </>
      )}
    </main>
  );
}

export interface AppProps {
  api?: LinmoveApi;
  initialLocale?: Locale;
}

export function App({ api, initialLocale = "ru" }: AppProps) {
  return (
    <I18nProvider initialLocale={initialLocale}>
      <WizardProvider api={api}>
        <div className="app-shell">
          <AppHeader />
          <WizardBody />
        </div>
      </WizardProvider>
    </I18nProvider>
  );
}

export default App;
