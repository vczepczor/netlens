import { create } from "zustand";

import i18n, { type Language } from "@/i18n";
import { commands } from "@/lib/bindings";
import { saveSetting, type Settings } from "@/lib/settings";
import {
  applyTheme,
  applyWindowTheme,
  DEFAULT_THEME,
  resolveTheme,
  systemPrefersDark,
  watchSystemTheme,
  type ResolvedTheme,
  type ThemePreference,
} from "@/lib/theme";

interface UiState {
  language: Language;
  /** The user's choice: light, dark or follow the OS. */
  theme: ThemePreference;
  /** The look actually shown (follows the OS for "system"). */
  resolvedTheme: ResolvedTheme;
  /** `null` until settings are loaded from disk (avoids flashing the notice). */
  disclaimerAccepted: boolean | null;
  /** Apply settings loaded at startup. */
  hydrate: (settings: Settings) => void;
  setLanguage: (language: Language) => Promise<void>;
  setTheme: (theme: ThemePreference) => Promise<void>;
  acceptDisclaimer: () => Promise<void>;
}

function applyLanguage(language: Language) {
  void i18n.changeLanguage(language);
  document.documentElement.lang = language;
}

/** Show `theme` in the page and the window title bar; returns what is shown. */
function showTheme(theme: ThemePreference): ResolvedTheme {
  const resolved = resolveTheme(theme, systemPrefersDark());
  applyTheme(resolved);
  void applyWindowTheme(theme);
  return resolved;
}

/** Persist a setting; a failure keeps the in-memory value and is only logged. */
async function persist<K extends keyof Settings>(key: K, value: Settings[K]) {
  try {
    await saveSetting(key, value);
  } catch (err) {
    console.error(`Failed to save setting "${key}"`, err);
  }
}

export const useUiStore = create<UiState>()((set) => ({
  language: i18n.language as Language,
  theme: DEFAULT_THEME,
  resolvedTheme: document.documentElement.classList.contains("dark") ? "dark" : "light",
  disclaimerAccepted: null,

  hydrate: (settings) => {
    applyLanguage(settings.language);
    set({
      language: settings.language,
      theme: settings.theme,
      resolvedTheme: showTheme(settings.theme),
      disclaimerAccepted: settings.disclaimerAccepted,
    });
  },

  setLanguage: async (language) => {
    applyLanguage(language);
    set({ language });
    await persist("language", language);
    // The tray menu is built by the backend in the saved language.
    try {
      await commands.refreshTray();
    } catch {
      // Not running inside Tauri (tests) – nothing to refresh.
    }
  },

  setTheme: async (theme) => {
    set({ theme, resolvedTheme: showTheme(theme) });
    await persist("theme", theme);
  },

  acceptDisclaimer: async () => {
    set({ disclaimerAccepted: true });
    await persist("disclaimerAccepted", true);
  },
}));

// "System" follows the OS live: re-apply when Windows/macOS switch light ↔ dark.
watchSystemTheme((dark) => {
  const { theme } = useUiStore.getState();
  if (theme !== "system") return;
  const resolved = resolveTheme(theme, dark);
  applyTheme(resolved);
  useUiStore.setState({ resolvedTheme: resolved });
});
