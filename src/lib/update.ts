import { useEffect } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Channel } from "@tauri-apps/api/core";

import { commands, events, type UpdateInfo, type UpdateProgress, type UpdateStatus } from "@/lib/bindings";

/** Settings card of automatic updates (`/settings#updates`). */
export const UPDATES_ANCHOR = "updates";

export const UPDATE_PENDING_KEY = ["updatePending"] as const;

/** The newer version found by the last check, if any (no network request). */
export function usePendingUpdate() {
  return useQuery({
    queryKey: UPDATE_PENDING_KEY,
    queryFn: () => commands.updatePending(),
    staleTime: Infinity,
  });
}

/** The update part of a check result, `null` when there is none. */
export function availableUpdate(status: UpdateStatus): UpdateInfo | null {
  if (status.state !== "available") return null;
  return { current: status.current, version: status.version, dateMs: status.dateMs, notes: status.notes };
}

/** "Check now": asks the update server and refreshes the pending update. */
export function useUpdateCheck() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: () => commands.updateCheck(),
    onSuccess: (status) => client.setQueryData(UPDATE_PENDING_KEY, availableUpdate(status)),
  });
}

/** Show updates found by the daily background check without a reload. */
export function useUpdateEvents() {
  const client = useQueryClient();
  useEffect(() => {
    let unlisten: (() => void) | undefined;
    let disposed = false;
    try {
      events.updateAvailableEvent
        .listen((e) => client.setQueryData(UPDATE_PENDING_KEY, e.payload.info))
        .then((fn) => (disposed ? fn() : (unlisten = fn)))
        .catch(() => {});
    } catch {
      // Not running inside Tauri (e.g. tests): nothing to listen to.
    }
    return () => {
      disposed = true;
      unlisten?.();
    };
  }, [client]);
}

/** Download, verify and install the pending update; NetScope restarts at the end. */
export async function installUpdate(onProgress: (progress: UpdateProgress) => void): Promise<void> {
  const channel = new Channel<UpdateProgress>();
  channel.onmessage = onProgress;
  await commands.updateInstall(channel);
}

/** Whole-number percentage, or `null` when the size is unknown. */
export function progressPercent(downloaded: number, total: number | null): number | null {
  if (total == null || total <= 0) return null;
  return Math.min(100, Math.floor((downloaded / total) * 100));
}
