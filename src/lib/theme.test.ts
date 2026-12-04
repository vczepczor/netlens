import { afterEach, describe, expect, it } from "vitest";

import { applyCachedTheme, applyTheme, isThemePreference, resolveTheme } from "@/lib/theme";

describe("theme", () => {
  afterEach(() => {
    localStorage.clear();
    document.documentElement.classList.remove("dark");
    document.documentElement.style.colorScheme = "";
  });

  it("resolves the preference against the system", () => {
    expect(resolveTheme("system", true)).toBe("dark");
    expect(resolveTheme("system", false)).toBe("light");
    expect(resolveTheme("dark", false)).toBe("dark");
    expect(resolveTheme("light", true)).toBe("light");
  });

  it("accepts only known preferences", () => {
    expect(isThemePreference("dark")).toBe(true);
    expect(isThemePreference("system")).toBe(true);
    expect(isThemePreference("blue")).toBe(false);
    expect(isThemePreference(undefined)).toBe(false);
  });

  it("switches the page and remembers it for the next start", () => {
    applyTheme("dark");
    expect(document.documentElement).toHaveClass("dark");
    expect(document.documentElement.style.colorScheme).toBe("dark");

    applyTheme("light");
    expect(document.documentElement).not.toHaveClass("dark");

    // Next start: the cached look is applied before settings load.
    applyTheme("dark");
    document.documentElement.classList.remove("dark");
    applyCachedTheme();
    expect(document.documentElement).toHaveClass("dark");
  });

  it("ignores a broken cache", () => {
    localStorage.setItem("netscope.theme", "purple");
    applyCachedTheme();
    expect(document.documentElement).not.toHaveClass("dark");
  });
});
