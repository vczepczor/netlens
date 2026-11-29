import type { TFunction } from "i18next";

import type { ErrorPayload } from "@/lib/bindings";

function isErrorPayload(value: unknown): value is ErrorPayload {
  return (
    typeof value === "object" &&
    value !== null &&
    typeof (value as ErrorPayload).code === "string" &&
    typeof (value as ErrorPayload).message === "string"
  );
}

/**
 * Turn an error rejected by a backend command into a translated message.
 * Uses the stable `code` from Rust (`errors.<code>` in cs/en.json) and falls
 * back to a generic message for unknown codes or non-backend errors.
 */
export function errorMessage(error: unknown, t: TFunction): string {
  if (isErrorPayload(error)) {
    const key = `errors.${error.code}`;
    // Dynamic key: i18next cannot type-check it, so check existence at runtime.
    if (t(key as never, { defaultValue: "" })) {
      return t(key as never);
    }
  }
  return t("errors.unknown");
}

/** The stable error code of a backend error, if it is one. */
export function errorCode(error: unknown): string | null {
  return isErrorPayload(error) ? error.code : null;
}
