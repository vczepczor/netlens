import type { Channel } from "@tauri-apps/api/core";
import { useQuery } from "@tanstack/react-query";

import {
  commands,
  type PortScanEvent,
  type PortScanOptions,
  type PortScanPhase,
  type PortService,
  UDP_FACT_KEYS,
} from "@/lib/bindings";
import { ipSortKey } from "@/lib/discovery";
import { useStreamingOperation } from "@/lib/operation";

export const DEFAULT_PORT_SCAN_OPTIONS: PortScanOptions = {
  profile: { kind: "common" },
  knownHostsOnly: true,
  identify: true,
  concurrency: 128,
  ratePerSecond: 300,
  timeoutMs: 1000,
  technique: "connect",
  udp: false,
};

/** One service: the same port number over TCP and UDP is two services. */
export function serviceKey(s: Pick<PortService, "port" | "protocol">): string {
  return `${s.port}/${s.protocol}`;
}

export type UdpFactKey = (typeof UDP_FACT_KEYS)[number];

/** A fact key the UI has a label for (`scan.udpFact.*`). */
export function isUdpFactKey(key: string): key is UdpFactKey {
  return (UDP_FACT_KEYS as readonly string[]).includes(key);
}

export const LAST_PORT_SCAN_KEY = ["lastPortScan"] as const;

export function useLastPortScan() {
  return useQuery({
    queryKey: LAST_PORT_SCAN_KEY,
    queryFn: () => commands.lastPortScan(),
  });
}

/** Coarse OS family from the latest SYN scan of a device (low confidence). */
export function useHostOsGuess(ip: string) {
  return useQuery({
    queryKey: ["hostOsGuess", ip],
    queryFn: () => commands.hostOsGuess(ip),
  });
}

export function useHostServices(ip: string) {
  return useQuery({
    queryKey: ["hostServices", ip],
    queryFn: () => commands.hostServices(ip),
  });
}

const startPortScan = (
  channel: Channel<PortScanEvent>,
  target: string,
  options: PortScanOptions,
  confirmPublic: boolean,
) => commands.startPortScan(target, options, confirmPublic, channel);

export function usePortScan() {
  return useStreamingOperation(startPortScan);
}

/** Latest state of every open port reported by a running scan. */
export function servicesFromEvents(events: PortScanEvent[]): PortService[] {
  const byKey = new Map<string, PortService>();
  for (const e of events) {
    if (e.type === "port") byKey.set(`${e.service.ip}:${serviceKey(e.service)}`, e.service);
  }
  return sortServices([...byKey.values()]);
}

export function sortServices(services: PortService[]): PortService[] {
  // Same port: TCP before UDP (as the backend sorts).
  return [...services].sort(
    (a, b) => ipSortKey(a.ip) - ipSortKey(b.ip) || a.port - b.port || a.protocol.localeCompare(b.protocol),
  );
}

/** Group services by IP, keeping IP order. */
export function groupByHost(services: PortService[]): [string, PortService[]][] {
  const groups = new Map<string, PortService[]>();
  for (const s of services) {
    const list = groups.get(s.ip) ?? [];
    list.push(s);
    groups.set(s.ip, list);
  }
  return [...groups.entries()];
}

export function latestPortProgress(
  events: PortScanEvent[],
): { phase: PortScanPhase; done: number; total: number } | null {
  for (let i = events.length - 1; i >= 0; i--) {
    const e = events[i];
    if (e.type === "progress") return { phase: e.phase, done: e.done, total: e.total };
  }
  return null;
}

/** "OpenSSH 9.6p1" from product + version. */
export function productText(s: PortService): string {
  return [s.service.product, s.service.version].filter(Boolean).join(" ");
}
