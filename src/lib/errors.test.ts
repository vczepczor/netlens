import { describe, expect, it } from "vitest";

import i18n from "@/i18n";
import { errorMessage } from "@/lib/errors";

describe("errorMessage", () => {
  const t = i18n.getFixedT("en");

  it("translates a known backend error code", () => {
    const err = { code: "scope.out_of_scope", message: "target 8.8.8.8 is outside" };
    expect(errorMessage(err, t)).toBe("The target is outside the allowed scan scope.");
  });

  it("falls back to a generic message for unknown codes", () => {
    const err = { code: "does.not_exist", message: "boom" };
    expect(errorMessage(err, t)).toBe("An unexpected error occurred.");
  });

  it("falls back for non-backend errors", () => {
    expect(errorMessage(new Error("network"), t)).toBe("An unexpected error occurred.");
  });
});
