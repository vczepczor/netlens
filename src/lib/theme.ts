import { getCurrentWindow } from "@tauri-apps/api/window";

/** What the user picked: follow the OS, or a fixed light/dark look. */
export const THEME_PREFERENCES = ["system", "light", "dark"] as const;
export type ThemePreference = (typeof THEME_PREFERENCES)[number];
/** The look actually shown. */
export type ResolvedTheme = "light" | "dark";

export const DEFAULT_THEME: ThemePreference = "system";

/** Last shown theme, read synchronously at startup so the window does not flash light. */
const CACHE_KEY = "netscope.theme";
const DARK_QUERY = "(prefers-color-scheme: dark)";

export function isThemePreference(value: unknown): value is ThemePreference {
  return THEME_PREFERENCES.includes(value as ThemePreference);
}

export function resolveTheme(preference: ThemePreference, systemDark: boolean): ResolvedTheme {
  if (preference === "system") return systemDark ? "dark" : "light";
  return preference;
}

/** Whether the OS (through the webview) prefers dark. False where unknown (tests). */
export function systemPrefersDark(): boolean {
  return typeof window.matchMedia === "function" && window.matchMedia(DARK_QUERY).matches;
}

/** Call `onChange` whenever the OS switches between light and dark; returns an unsubscribe. */
export function watchSystemTheme(onChange: (dark: boolean) => void): () => void {
  if (typeof window.matchMedia !== "function") return () => {};
  const query = window.matchMedia(DARK_QUERY);
  const listener = (e: MediaQueryListEvent) => onChange(e.matches);
  query.addEventListener("change", listener);
  return () => query.removeEventListener("change", listener);
}

/** Switch the page between light and dark (Tailwind `dark` class + native controls). */
export function applyTheme(theme: ResolvedTheme): void {
  const root = document.documentElement;
  root.classList.toggle("dark", theme === "dark");
  root.style.colorScheme = theme;
  try {
    localStorage.setItem(CACHE_KEY, theme);
  } catch {
    // Storage unavailable – only the startup flash comes back.
  }
}

/** Apply the theme shown last time, before React renders (avoids a light flash). */
export function applyCachedTheme(): void {
  let cached: string | null = null;
  try {
    cached = localStorage.getItem(CACHE_KEY);
  } catch {
    // Storage unavailable – keep the default light look until settings load.
  }
  if (cached === "light" || cached === "dark") applyTheme(cached);
}

/**
 * Match the native title bar to the preference (`null` = follow the OS).
 * Changing the window theme also changes what the webview reports as the
 * system preference, so "system" must pass `null`, not the resolved theme.
 */
export async function applyWindowTheme(preference: ThemePreference): Promise<void> {
  try {
    await getCurrentWindow().setTheme(preference === "system" ? null : preference);
  } catch {
    // Not running inside Tauri (tests, plain browser) – nothing to change.
  }
}
