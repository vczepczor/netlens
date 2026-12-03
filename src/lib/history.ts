import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { commands, type ScanRecord, type ServiceLabel } from "@/lib/bindings";
import { LAST_DISCOVERY_KEY } from "@/lib/discovery";
import { LAST_PORT_SCAN_KEY } from "@/lib/portscan";

/** Same key as `LAST_UPNP_CHECK_KEY` in `@/lib/upnp` (not imported: that module imports this one). */
const LAST_UPNP_CHECK = ["lastUpnpCheck"] as const;

/** Scan kinds as stored by the backend (`scans.kind`). */
export const SCAN_KINDS = ["discovery", "ports", "upnp"] as const;
export type ScanKind = (typeof SCAN_KINDS)[number];

export const HISTORY_PAGE_SIZE = 50;

export const HISTORY_KEY = ["scanHistory"] as const;

/** Scan history, newest first, loaded page by page. */
export function useScanHistory(kind: ScanKind | null) {
  return useInfiniteQuery({
    queryKey: [...HISTORY_KEY, kind],
    queryFn: ({ pageParam }) => commands.listScans(kind, HISTORY_PAGE_SIZE, pageParam),
    initialPageParam: null as number | null,
    getNextPageParam: (last) => (last.length < HISTORY_PAGE_SIZE ? undefined : last[last.length - 1].scan.id),
  });
}

export function useScanDetail(scanId: number) {
  return useQuery({
    queryKey: ["scanDetail", scanId],
    queryFn: () => commands.scanDetail(scanId),
  });
}

/** Changes against `baseScanId`, or the previous scan of the same target when `null`. */
export function useScanDiff(scanId: number, baseScanId: number | null) {
  return useQuery({
    queryKey: ["scanDiff", scanId, baseScanId],
    queryFn: () => commands.scanDiff(scanId, baseScanId),
  });
}

/** "ssh · OpenSSH 9.6p1"; `null` when nothing was identified. */
export function serviceLabelText(label: ServiceLabel): string | null {
  const product = [label.product, label.version].filter(Boolean).join(" ");
  return [label.name, product].filter(Boolean).join(" · ") || null;
}

/** Delete a scan; history and "last scan" views refetch afterwards. */
export function useDeleteScan() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (scanId: number) => commands.deleteScan(scanId),
    onSettled: () => {
      for (const key of [HISTORY_KEY, LAST_DISCOVERY_KEY, LAST_PORT_SCAN_KEY, LAST_UPNP_CHECK, ["scanDiff"]]) {
        void client.invalidateQueries({ queryKey: key });
      }
    },
  });
}

/** "45 s", "3 min 5 s", "1 h 12 min"; `null` while unknown. */
export function formatDuration(ms: number | null): string | null {
  if (ms == null || ms < 0) return null;
  const s = Math.round(ms / 1000);
  if (s < 60) return `${s} s`;
  const m = Math.floor(s / 60);
  if (m < 60) return s % 60 ? `${m} min ${s % 60} s` : `${m} min`;
  const h = Math.floor(m / 60);
  return m % 60 ? `${h} h ${m % 60} min` : `${h} h`;
}

export function formatDateTime(ms: number | null, locale: string): string {
  return ms == null ? "—" : new Date(ms).toLocaleString(locale);
}

/** How long a finished scan took, formatted; `null` while running or unknown. */
export function scanDuration(scan: ScanRecord): string | null {
  return scan.finishedMs == null || scan.startedMs == null ? null : formatDuration(scan.finishedMs - scan.startedMs);
}
