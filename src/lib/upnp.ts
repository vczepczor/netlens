import { useEffect } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import type { Channel } from "@tauri-apps/api/core";

import { commands, type Finding, type PortMapping, type UpnpCheckEvent } from "@/lib/bindings";
import { HISTORY_KEY } from "@/lib/history";
import { useStreamingOperation } from "@/lib/operation";
import { invalidateSecurity } from "@/lib/security";

export const LAST_UPNP_CHECK_KEY = ["lastUpnpCheck"] as const;

/** Rule of a mapping to remote administration, file sharing or a database. */
export const RISKY_MAPPING_RULE = "upnp-risky-port-mapping";

export function useLastUpnpCheck() {
  return useQuery({
    queryKey: LAST_UPNP_CHECK_KEY,
    queryFn: () => commands.lastUpnpCheck(),
  });
}

const startCheck = (channel: Channel<UpnpCheckEvent>) => commands.startUpnpCheck(channel);

/** Run a router check; saved results, findings and history refetch when it ends. */
export function useUpnpCheck() {
  const client = useQueryClient();
  const op = useStreamingOperation(startCheck);
  const last = op.events.at(-1);

  useEffect(() => {
    if (last?.type !== "finished") return;
    client.setQueryData(LAST_UPNP_CHECK_KEY, last.check);
    invalidateSecurity(client);
    void client.invalidateQueries({ queryKey: HISTORY_KEY });
  }, [last, client]);

  return { ...op, error: last?.type === "failed" ? last.error : op.startError };
}

/** The finding the backend produced for a mapping, if any (risky or not). */
export function mappingFinding(
  findings: Finding[] | undefined,
  routerIp: string | null,
  m: PortMapping,
): Finding | undefined {
  return findings?.find(
    (f) =>
      f.hostIp === routerIp &&
      f.port === m.externalPort &&
      f.protocol === m.protocol.toLowerCase() &&
      f.ruleId.startsWith("upnp-"),
  );
}

/** "permanent" or "2 h 5 min" style lease; seconds as the backend sends them. */
export function leaseParts(seconds: number): { hours: number; minutes: number } | null {
  if (seconds === 0) return null;
  return { hours: Math.floor(seconds / 3600), minutes: Math.ceil((seconds % 3600) / 60) };
}
