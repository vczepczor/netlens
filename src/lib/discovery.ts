import type { Channel } from "@tauri-apps/api/core";
import { useQuery } from "@tanstack/react-query";

import {
  commands,
  type DiscoveryEvent,
  type DiscoveryOptions,
  type DiscoveryPhase,
  type Host,
} from "@/lib/bindings";
import { useStreamingOperation } from "@/lib/operation";

export const DEFAULT_DISCOVERY_OPTIONS: DiscoveryOptions = {
  ping: true,
  arp: true,
  mdns: true,
  ssdp: true,
  netbios: true,
  reverseDns: true,
  arpSweep: false,
  concurrency: 64,
  ratePerSecond: 200,
  timeoutMs: 1000,
};

export const LAST_DISCOVERY_KEY = ["lastDiscovery"] as const;

export function useSuggestedTargets() {
  return useQuery({
    queryKey: ["suggestedTargets"],
    queryFn: () => commands.suggestedTargets(),
    staleTime: 60_000,
  });
}

export function useLastDiscovery() {
  return useQuery({
    queryKey: LAST_DISCOVERY_KEY,
    queryFn: () => commands.lastDiscovery(),
  });
}

const startDiscovery = (
  channel: Channel<DiscoveryEvent>,
  target: string,
  options: DiscoveryOptions,
  confirmPublic: boolean,
) => commands.startDiscovery(target, options, confirmPublic, channel);

export function useDiscovery() {
  return useStreamingOperation(startDiscovery);
}

/** Numeric value of an IPv4 address for sorting (unknown → end). */
export function ipSortKey(ip: string): number {
  const parts = ip.split(".").map(Number);
  if (parts.length !== 4 || parts.some((p) => !Number.isInteger(p) || p < 0 || p > 255)) {
    return Number.MAX_SAFE_INTEGER;
  }
  return ((parts[0] * 256 + parts[1]) * 256 + parts[2]) * 256 + parts[3];
}

/** Latest state of every host reported by a running scan, sorted by IP. */
export function hostsFromEvents(events: DiscoveryEvent[]): Host[] {
  const byIp = new Map<string, Host>();
  for (const e of events) {
    if (e.type === "host") byIp.set(e.host.ip, e.host);
  }
  return [...byIp.values()].sort((a, b) => ipSortKey(a.ip) - ipSortKey(b.ip));
}

export interface ScanProgress {
  phase: DiscoveryPhase;
  done: number;
  total: number;
}

/** The most recent progress event, if any. */
export function latestProgress(events: DiscoveryEvent[]): ScanProgress | null {
  for (let i = events.length - 1; i >= 0; i--) {
    const e = events[i];
    if (e.type === "progress") return { phase: e.phase, done: e.done, total: e.total };
  }
  return null;
}

/** Does `error` say the range needs a public-scan confirmation? */
export function needsPublicConfirmation(error: unknown): boolean {
  return (
    typeof error === "object" &&
    error !== null &&
    (error as { code?: unknown }).code === "scope.requires_confirmation"
  );
}

/** Text that the device filter matches against. */
export function hostSearchText(host: Host): string {
  return [host.ip, host.mac, host.vendor, host.displayName, ...host.names.map((n) => n.name)]
    .filter(Boolean)
    .join(" ")
    .toLowerCase();
}
