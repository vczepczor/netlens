import { CircleAlert } from "lucide-react";
import { useTranslation } from "react-i18next";

import { errorMessage } from "@/lib/errors";

/** Translated backend error (by its `code`) with the technical detail below. */
export function ErrorAlert({ error }: { error: unknown }) {
  const { t } = useTranslation();
  const detail =
    typeof error === "object" && error !== null && "message" in error
      ? String((error as { message: unknown }).message)
      : null;

  return (
    <div
      role="alert"
      className="flex gap-2 rounded-lg border border-destructive/30 bg-destructive/5 p-3 text-sm"
    >
      <CircleAlert className="mt-0.5 size-4 shrink-0 text-destructive" />
      <div className="space-y-1">
        <p className="font-medium text-destructive">{errorMessage(error, t)}</p>
        {detail && <p className="font-mono text-xs text-muted-foreground">{detail}</p>}
      </div>
    </div>
  );
}
