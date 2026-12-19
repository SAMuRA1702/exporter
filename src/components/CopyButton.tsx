import { Check, Copy } from "lucide-react";
import { useState } from "react";

import { useI18n } from "../i18n";

export interface CopyButtonProps {
  text: string;
  label?: string;
  copiedLabel?: string;
  className?: string;
}

export function CopyButton({
  text,
  label,
  copiedLabel,
  className = "btn btn-secondary btn-sm",
}: CopyButtonProps) {
  const { t } = useI18n();
  const [copied, setCopied] = useState(false);

  const handleCopy = async (): Promise<void> => {
    try {
      await navigator.clipboard?.writeText(text);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  };

  return (
    <button
      type="button"
      className={className}
      onClick={() => void handleCopy()}
    >
      {copied ? (
        <>
          <Check size={14} aria-hidden="true" />
          {copiedLabel ?? t("common.copied")}
        </>
      ) : (
        <>
          <Copy size={14} aria-hidden="true" />
          {label ?? t("common.copy")}
        </>
      )}
    </button>
  );
}
