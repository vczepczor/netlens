import { load, type Store } from "@tauri-apps/plugin-store";

import { DEFAULT_LANGUAGE, isLanguage, type Language } from "@/i18n";

/** Persisted user settings (stored by tauri-plugin-store in the app data dir). */
export interface Settings {
  language: Language;
  /** User confirmed the "only scan networks you own" notice. */
  disclaimerAccepted: boolean;
  /** Look up CVEs online (NVD, CISA KEV) after port scans. Read by the backend. */
  cveOnlineLookup: boolean;
  /** Optional NVD API key (higher rate limit). Read by the backend. */
  nvdApiKey: string;
}

export const DEFAULT_SETTINGS: Settings = {
  language: DEFAULT_LANGUAGE,
  disclaimerAccepted: false,
  cveOnlineLookup: true,
  nvdApiKey: "",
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
  const disclaimerAccepted = await store.get<unknown>("disclaimerAccepted");
  const cveOnlineLookup = await store.get<unknown>("cveOnlineLookup");
  const nvdApiKey = await store.get<unknown>("nvdApiKey");
  return {
    language: isLanguage(language) ? language : DEFAULT_SETTINGS.language,
    disclaimerAccepted: disclaimerAccepted === true,
    cveOnlineLookup: typeof cveOnlineLookup === "boolean" ? cveOnlineLookup : DEFAULT_SETTINGS.cveOnlineLookup,
    nvdApiKey: typeof nvdApiKey === "string" ? nvdApiKey : DEFAULT_SETTINGS.nvdApiKey,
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
