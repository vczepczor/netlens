import { useState } from "react";
import { CalendarClock, Pencil, Play, Plus, Trash2 } from "lucide-react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router";

import { ErrorAlert } from "@/components/ErrorAlert";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { ScanStatusBadge } from "@/features/history/ScanStatusBadge";
import { ScheduleDialog } from "@/features/history/ScheduleDialog";
import type { Schedule } from "@/lib/bindings";
import { errorMessage } from "@/lib/errors";
import { formatDateTime } from "@/lib/history";
import {
  ruleText,
  useDeleteSchedule,
  useRunScheduleNow,
  useSchedules,
  useSetScheduleEnabled,
} from "@/lib/schedules";

function ScheduleRow({ schedule, onEdit, onDelete }: { schedule: Schedule; onEdit: () => void; onDelete: () => void }) {
  const { t, i18n } = useTranslation();
  const setEnabled = useSetScheduleEnabled();
  const runNow = useRunScheduleNow();
  const { settings } = schedule;
  const running = schedule.lastStatus === "running";

  return (
    <li className="space-y-2 py-3" data-testid={`schedule-${schedule.id}`}>
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <span className="font-medium">{settings.name}</span>
        <span className="font-mono text-xs">{settings.target}</span>
        <span className="text-sm text-muted-foreground">
          {t(`schedules.kind.${settings.kind}`)}
          {settings.kind === "discoveryAndPorts" && settings.udp && ` ${t("schedules.kindUdp")}`} ·{" "}
          {ruleText(settings.rule, t)}
        </span>
        <div className="ml-auto flex items-center gap-1">
          <label className="mr-2 flex items-center gap-2 text-sm">
            <Checkbox
              checked={settings.enabled}
              disabled={setEnabled.isPending}
              onCheckedChange={(checked) => setEnabled.mutate({ id: schedule.id, enabled: checked === true })}
            />
            {t("schedules.enabled")}
          </label>
          <Button variant="outline" size="sm" disabled={running || runNow.isPending} onClick={() => runNow.mutate(schedule.id)}>
            <Play /> {t("schedules.runNow")}
          </Button>
          <Button variant="ghost" size="icon-xs" aria-label={t("schedules.edit")} title={t("schedules.edit")} onClick={onEdit}>
            <Pencil />
          </Button>
          <Button
            variant="ghost"
            size="icon-xs"
            aria-label={t("schedules.delete.action")}
            title={t("schedules.delete.action")}
            onClick={onDelete}
          >
            <Trash2 />
          </Button>
        </div>
      </div>
      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted-foreground">
        <span>
          {t("schedules.next")}:{" "}
          {settings.enabled ? formatDateTime(schedule.nextRunMs, i18n.language) : t("schedules.disabled")}
        </span>
        {schedule.lastRunMs != null && (
          <span className="flex items-center gap-1.5">
            {t("schedules.last")}: {formatDateTime(schedule.lastRunMs, i18n.language)}
            {schedule.lastStatus && <ScanStatusBadge status={schedule.lastStatus} />}
          </span>
        )}
        {schedule.lastScanId != null && !running && (
          <Link to={`/history/${schedule.lastScanId}?tab=changes`} className="text-primary underline-offset-4 hover:underline">
            {t("schedules.showChanges")}
          </Link>
        )}
      </div>
      {schedule.lastStatus === "failed" && schedule.lastError && (
        <p className="text-xs text-destructive">{errorMessage(schedule.lastError, t)}</p>
      )}
      {(setEnabled.error ?? runNow.error) != null && <ErrorAlert error={setEnabled.error ?? runNow.error} />}
    </li>
  );
}

/** Scheduled scans: list, create, edit, delete, run now. */
export function ScheduledScans() {
  const { t } = useTranslation();
  const schedules = useSchedules();
  const remove = useDeleteSchedule();
  const [editing, setEditing] = useState<Schedule | "new" | null>(null);
  const [deleting, setDeleting] = useState<Schedule | null>(null);

  const list = schedules.data ?? [];

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <CalendarClock className="size-5" />
          {t("schedules.title")}
          <Button size="sm" className="ml-auto" onClick={() => setEditing("new")}>
            <Plus /> {t("schedules.add")}
          </Button>
        </CardTitle>
        <CardDescription>{t("schedules.subtitle")}</CardDescription>
      </CardHeader>
      <CardContent>
        {schedules.error != null && <ErrorAlert error={schedules.error} />}
        {schedules.data && list.length === 0 && <p className="text-sm text-muted-foreground">{t("schedules.empty")}</p>}
        {list.length > 0 && (
          <ul className="divide-y">
            {list.map((s) => (
              <ScheduleRow key={s.id} schedule={s} onEdit={() => setEditing(s)} onDelete={() => setDeleting(s)} />
            ))}
          </ul>
        )}
      </CardContent>

      <ScheduleDialog schedule={editing} onClose={() => setEditing(null)} />

      <Dialog open={deleting != null} onOpenChange={(open) => !open && setDeleting(null)}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t("schedules.delete.title")}</DialogTitle>
            <DialogDescription>{t("schedules.delete.description", { name: deleting?.settings.name })}</DialogDescription>
          </DialogHeader>
          {remove.error != null && <ErrorAlert error={remove.error} />}
          <DialogFooter>
            <Button variant="outline" onClick={() => setDeleting(null)}>
              {t("schedules.form.cancel")}
            </Button>
            <Button
              variant="destructive"
              disabled={remove.isPending}
              onClick={() => deleting && remove.mutate(deleting.id, { onSuccess: () => setDeleting(null) })}
            >
              {t("schedules.delete.confirm")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </Card>
  );
}
