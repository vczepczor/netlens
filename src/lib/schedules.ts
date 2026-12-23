import { useEffect } from "react";
import { useMutation, useQuery, useQueryClient, type QueryClient } from "@tanstack/react-query";
import type { TFunction } from "i18next";

import { commands, events, type ScheduleRule, type ScheduleSettings } from "@/lib/bindings";
import { LAST_DISCOVERY_KEY } from "@/lib/discovery";
import { HISTORY_KEY } from "@/lib/history";
import { LAST_PORT_SCAN_KEY } from "@/lib/portscan";
import { invalidateSecurity } from "@/lib/security";

export const SCHEDULES_KEY = ["schedules"] as const;

/** Weekday indexes as the backend expects them (0 = Monday). */
export const WEEKDAYS = [0, 1, 2, 3, 4, 5, 6] as const;

const WEEKDAY_KEYS = [
  "schedules.weekdays.0",
  "schedules.weekdays.1",
  "schedules.weekdays.2",
  "schedules.weekdays.3",
  "schedules.weekdays.4",
  "schedules.weekdays.5",
  "schedules.weekdays.6",
] as const;

export function weekdayName(weekday: number, t: TFunction): string {
  return t(WEEKDAY_KEYS[weekday] ?? WEEKDAY_KEYS[0]);
}

export const DEFAULT_SCHEDULE: ScheduleSettings = {
  name: "",
  target: "",
  kind: "discoveryAndPorts",
  portProfile: { kind: "common" },
  udp: false,
  rule: { kind: "daily", hour: 2, minute: 0 },
  enabled: true,
};

export function useSchedules() {
  return useQuery({
    queryKey: SCHEDULES_KEY,
    queryFn: () => commands.listSchedules(),
  });
}

function useScheduleMutation<T>(fn: (input: T) => Promise<unknown>) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: fn,
    onSettled: () => void client.invalidateQueries({ queryKey: SCHEDULES_KEY }),
  });
}

export function useSaveSchedule() {
  return useScheduleMutation(({ id, settings }: { id: number | null; settings: ScheduleSettings }) =>
    commands.saveSchedule(id, settings),
  );
}

export function useSetScheduleEnabled() {
  return useScheduleMutation(({ id, enabled }: { id: number; enabled: boolean }) =>
    commands.setScheduleEnabled(id, enabled),
  );
}

export function useDeleteSchedule() {
  return useScheduleMutation((id: number) => commands.deleteSchedule(id));
}

export function useRunScheduleNow() {
  return useScheduleMutation((id: number) => commands.runScheduleNow(id));
}

/** Refetch everything a scheduled scan may have changed. */
function invalidateAfterRun(client: QueryClient, finished: boolean) {
  void client.invalidateQueries({ queryKey: SCHEDULES_KEY });
  if (!finished) return;
  for (const key of [HISTORY_KEY, LAST_DISCOVERY_KEY, LAST_PORT_SCAN_KEY, ["scanDiff"], ["scanDetail"]]) {
    void client.invalidateQueries({ queryKey: key });
  }
  invalidateSecurity(client);
}

/** Keep open screens fresh while scheduled scans run in the background. */
export function useScheduleRunEvents() {
  const client = useQueryClient();
  useEffect(() => {
    let unlisten: (() => void) | undefined;
    let disposed = false;
    try {
      events.scheduleRunEvent
        .listen((e) => invalidateAfterRun(client, e.payload.status != null))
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

const pad = (n: number) => String(n).padStart(2, "0");

export function timeText(hour: number, minute: number): string {
  return `${pad(hour)}:${pad(minute)}`;
}

/** "Every 6 h", "Daily at 02:00", "Every Monday at 07:30". */
export function ruleText(rule: ScheduleRule, t: TFunction): string {
  switch (rule.kind) {
    case "interval":
      return t("schedules.rule.intervalText", { hours: rule.hours });
    case "daily":
      return t("schedules.rule.dailyText", { time: timeText(rule.hour, rule.minute) });
    case "weekly":
      return t("schedules.rule.weeklyText", {
        day: weekdayName(rule.weekday, t),
        time: timeText(rule.hour, rule.minute),
      });
  }
}
