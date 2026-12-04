import { load, type Store } from "@tauri-apps/plugin-store";

import { DEFAULT_LANGUAGE, isLanguage, type Language } from "@/i18n";
import type { AlertSettings } from "@/lib/bindings";
import { DEFAULT_THEME, isThemePreference, type ThemePreference } from "@/lib/theme";

/** Persisted user settings (stored by tauri-plugin-store in the app data dir). */
export interface Settings {
  language: Language;
  /** Light, dark or follow the OS. */
  theme: ThemePreference;
  /** User confirmed the "only scan networks you own" notice. */
  disclaimerAccepted: boolean;
  /** Look up CVEs online (NVD, CISA KEV) after port scans. Read by the backend. */
  cveOnlineLookup: boolean;
  /** Optional NVD API key (higher rate limit). Read by the backend. */
  nvdApiKey: string;
  /** OS notifications after scheduled scans. Read by the backend. */
  alerts: AlertSettings;
  /** Closing the window keeps NetScope in the tray while schedules are on. Read by the backend. */
  hideOnClose: boolean;
  /** Check for updates once a day. Read by the backend. */
  autoUpdateCheck: boolean;
}

/** Same defaults as `AlertSettings::default()` in Rust: everything on. */
export const DEFAULT_ALERTS: AlertSettings = {
  enabled: true,
  newDevices: true,
  newPorts: true,
  findings: true,
  failures: true,
};

function parseAlerts(value: unknown): AlertSettings {
  const alerts = { ...DEFAULT_ALERTS };
  if (typeof value === "object" && value !== null) {
    for (const key of Object.keys(DEFAULT_ALERTS) as (keyof AlertSettings)[]) {
      const v = (value as Record<string, unknown>)[key];
      if (typeof v === "boolean") alerts[key] = v;
    }
  }
  return alerts;
}

export const DEFAULT_SETTINGS: Settings = {
  language: DEFAULT_LANGUAGE,
  theme: DEFAULT_THEME,
  disclaimerAccepted: false,
  cveOnlineLookup: true,
  nvdApiKey: "",
  alerts: DEFAULT_ALERTS,
  hideOnClose: true,
  autoUpdateCheck: true,
};

const SETTINGS_FILE = "settings.json";

let storePromise: Promise<Store> | null = null;

function getStore(): Promise<Store> {
  storePromise ??= load(SETTINGS_FILE, { defaults: { ...DEFAULT_SETTINGS } }).catch(
    (err: unknown) => {
      // Do not cache a failed load; the next call retries.
      storePromise = null;
      throw err;
    },
  );
  return storePromise;
}

/** Read all settings, falling back to defaults for missing or invalid values. */
export async function loadSettings(): Promise<Settings> {
  const store = await getStore();
  const language = await store.get<unknown>("language");
  const theme = await store.get<unknown>("theme");
  const disclaimerAccepted = await store.get<unknown>("disclaimerAccepted");
  const cveOnlineLookup = await store.get<unknown>("cveOnlineLookup");
  const nvdApiKey = await store.get<unknown>("nvdApiKey");
  const alerts = await store.get<unknown>("alerts");
  const hideOnClose = await store.get<unknown>("hideOnClose");
  const autoUpdateCheck = await store.get<unknown>("autoUpdateCheck");
  return {
    language: isLanguage(language) ? language : DEFAULT_SETTINGS.language,
    theme: isThemePreference(theme) ? theme : DEFAULT_SETTINGS.theme,
    disclaimerAccepted: disclaimerAccepted === true,
    cveOnlineLookup: typeof cveOnlineLookup === "boolean" ? cveOnlineLookup : DEFAULT_SETTINGS.cveOnlineLookup,
    nvdApiKey: typeof nvdApiKey === "string" ? nvdApiKey : DEFAULT_SETTINGS.nvdApiKey,
    alerts: parseAlerts(alerts),
    hideOnClose: typeof hideOnClose === "boolean" ? hideOnClose : DEFAULT_SETTINGS.hideOnClose,
    autoUpdateCheck: typeof autoUpdateCheck === "boolean" ? autoUpdateCheck : DEFAULT_SETTINGS.autoUpdateCheck,
  };
}

/** Persist a single setting immediately. */
export async function saveSetting<K extends keyof Settings>(
  key: K,
  value: Settings[K],
): Promise<void> {
  const store = await getStore();
  await store.set(key, value);
  await store.save();
}
