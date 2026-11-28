import { create } from "zustand";

import i18n, { type Language } from "@/i18n";
import { commands } from "@/lib/bindings";
import { saveSetting, type Settings } from "@/lib/settings";

interface UiState {
  language: Language;
  /** `null` until settings are loaded from disk (avoids flashing the notice). */
  disclaimerAccepted: boolean | null;
  /** Apply settings loaded at startup. */
  hydrate: (settings: Settings) => void;
  setLanguage: (language: Language) => Promise<void>;
  acceptDisclaimer: () => Promise<void>;
}

function applyLanguage(language: Language) {
  void i18n.changeLanguage(language);
  document.documentElement.lang = language;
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
  disclaimerAccepted: null,

  hydrate: (settings) => {
    applyLanguage(settings.language);
    set({
      language: settings.language,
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

  acceptDisclaimer: async () => {
    set({ disclaimerAccepted: true });
    await persist("disclaimerAccepted", true);
  },
}));
