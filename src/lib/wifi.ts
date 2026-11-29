import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { commands, type WifiBand, type WifiNetwork, type WifiSecurity } from "@/lib/bindings";

export const WIFI_SCAN_KEY = ["wifiScan"] as const;

/** The OS's cached list of networks (fast). */
export function useWifiScan() {
  return useQuery({
    queryKey: WIFI_SCAN_KEY,
    queryFn: () => commands.wifiScan(false),
    staleTime: 30_000,
    retry: false,
  });
}

/** Ask the OS for a fresh scan (a few seconds) and replace the cached result. */
export function useWifiRefresh() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: () => commands.wifiScan(true),
    onSuccess: (scan) => client.setQueryData(WIFI_SCAN_KEY, scan),
  });
}

/** Colour per security level: red = broken, amber = outdated, green = current. */
export const SECURITY_CLASS: Record<WifiSecurity, string> = {
  open: "border-red-600 text-red-700 dark:text-red-400",
  wep: "border-red-600 text-red-700 dark:text-red-400",
  wpa: "border-amber-500 text-amber-700 dark:text-amber-400",
  wpaWpa2: "border-amber-500 text-amber-700 dark:text-amber-400",
  owe: "border-sky-500 text-sky-700 dark:text-sky-400",
  wpa2: "",
  wpa2Wpa3: "border-emerald-600 text-emerald-700 dark:text-emerald-400",
  wpa3: "border-emerald-600 text-emerald-700 dark:text-emerald-400",
  unknown: "",
};

export const BAND_LABEL: Record<WifiBand, string> = { band2: "2,4 GHz", band5: "5 GHz", band6: "6 GHz" };

export interface SsidGroup {
  key: string;
  ssid: string | null;
  /** Strongest access point of the network. */
  best: WifiNetwork;
  accessPoints: number;
}

/** One row per SSID (hidden networks stay separate), strongest access point first. */
export function groupBySsid(networks: WifiNetwork[]): SsidGroup[] {
  const groups = new Map<string, SsidGroup>();
  for (const n of networks) {
    const key = n.ssid ?? `hidden:${n.bssid}`;
    const g = groups.get(key);
    if (!g) {
      groups.set(key, { key, ssid: n.ssid, best: n, accessPoints: 1 });
    } else {
      g.accessPoints++;
      if (n.rssiDbm > g.best.rssiDbm || n.connected) g.best = n;
    }
  }
  return [...groups.values()];
}

export type NetworkSort = "signal" | "ssid" | "channel";

export function sortNetworks<T extends { best?: WifiNetwork } | WifiNetwork>(rows: T[], by: NetworkSort): T[] {
  const net = (r: T): WifiNetwork => ("best" in r && r.best ? r.best : (r as WifiNetwork));
  return [...rows].sort((a, b) => {
    const x = net(a);
    const y = net(b);
    if (by === "ssid") return (x.ssid ?? "￿").localeCompare(y.ssid ?? "￿");
    if (by === "channel") return (x.band ?? "").localeCompare(y.band ?? "") || (x.channel ?? 0) - (y.channel ?? 0);
    return y.rssiDbm - x.rssiDbm;
  });
}
