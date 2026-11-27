import type { Channel } from "@tauri-apps/api/core";
import { useQuery } from "@tanstack/react-query";

import {
  commands,
  type LatencyStats,
  type PingEvent,
  type PingOptions,
  type TraceEvent,
  type TracerouteOptions,
} from "@/lib/bindings";
import { useStreamingOperation } from "@/lib/operation";

export const DEFAULT_PING_OPTIONS: PingOptions = {
  count: 4,
  intervalMs: 1000,
  timeoutMs: 2000,
  method: { kind: "auto" },
};

export const DEFAULT_TRACE_OPTIONS: TracerouteOptions = {
  maxHops: 30,
  timeoutMs: 2000,
  probesPerHop: 3,
  resolveHostnames: true,
};

/** Network interfaces; refetched on demand. */
export function useInterfaces() {
  return useQuery({
    queryKey: ["interfaces"],
    queryFn: () => commands.listInterfaces(),
    staleTime: 30_000,
  });
}

const startPing = (channel: Channel<PingEvent>, target: string, options: PingOptions) =>
  commands.startPing(target, options, channel);

const startTrace = (channel: Channel<TraceEvent>, target: string, options: TracerouteOptions) =>
  commands.startTraceroute(target, options, channel);

export function usePing() {
  return useStreamingOperation(startPing);
}

export function useTraceroute() {
  return useStreamingOperation(startTrace);
}

/** Final statistics of a ping run, if it finished. */
export function pingStats(events: PingEvent[]): LatencyStats | null {
  for (const e of events) {
    if (e.type === "finished") return e.stats;
  }
  return null;
}

/** Format milliseconds for display (1 decimal). */
export function formatMs(ms: number | null | undefined): string {
  return ms == null ? "—" : ms.toFixed(1);
}

/** Format a percentage (0–100) without decimals. */
export function formatPercent(value: number | null | undefined): string {
  return value == null ? "—" : value.toFixed(0);
}
