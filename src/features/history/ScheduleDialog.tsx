import { useState } from "react";
import { ShieldCheck } from "lucide-react";
import { useTranslation } from "react-i18next";

import { ErrorAlert } from "@/components/ErrorAlert";
import { NativeSelect } from "@/components/NativeSelect";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import type { Schedule, ScheduleKind, ScheduleRule, ScheduleSettings } from "@/lib/bindings";
import { useSuggestedTargets } from "@/lib/discovery";
import { DEFAULT_SCHEDULE, WEEKDAYS, timeText, useSaveSchedule, weekdayName } from "@/lib/schedules";

type RuleKind = ScheduleRule["kind"];

/** Rule of another kind, keeping the time where it makes sense. */
function switchRule(rule: ScheduleRule, kind: RuleKind): ScheduleRule {
  const hour = rule.kind === "interval" ? 2 : rule.hour;
  const minute = rule.kind === "interval" ? 0 : rule.minute;
  switch (kind) {
    case "interval":
      return { kind, hours: 24 };
    case "daily":
      return { kind, hour, minute };
    case "weekly":
      return { kind, weekday: rule.kind === "weekly" ? rule.weekday : 0, hour, minute };
  }
}

function parseTime(value: string): { hour: number; minute: number } | null {
  const [h, m] = value.split(":").map(Number);
  return Number.isInteger(h) && Number.isInteger(m) ? { hour: h, minute: m } : null;
}

interface Props {
  /** Schedule to edit, `"new"` to create one, `null` = closed. */
  schedule: Schedule | "new" | null;
  onClose: () => void;
}

export function ScheduleDialog({ schedule, onClose }: Props) {
  return (
    <Dialog open={schedule != null} onOpenChange={(open) => !open && onClose()}>
      {schedule != null && (
        <ScheduleForm key={schedule === "new" ? "new" : schedule.id} schedule={schedule} onClose={onClose} />
      )}
    </Dialog>
  );
}

function ScheduleForm({ schedule, onClose }: { schedule: Schedule | "new"; onClose: () => void }) {
  const { t } = useTranslation();
  const suggestions = useSuggestedTargets();
  const save = useSaveSchedule();
  const editing = schedule !== "new";
  const [form, setForm] = useState<ScheduleSettings>(editing ? schedule.settings : DEFAULT_SCHEDULE);
  const update = (patch: Partial<ScheduleSettings>) => setForm((f) => ({ ...f, ...patch }));

  const [targetTouched, setTargetTouched] = useState(editing);
  const localTargets = (suggestions.data ?? []).filter((s) => s.isLocal);
  // Default target: the main local subnet, once known (until edited).
  const target = targetTouched ? form.target : form.target || (localTargets[0]?.cidr ?? "");
  const rule = form.rule;

  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    save.mutate(
      { id: editing ? schedule.id : null, settings: { ...form, target } },
      { onSuccess: onClose },
    );
  };

  return (
    <DialogContent className="sm:max-w-lg">
      <form onSubmit={submit} className="space-y-4">
        <DialogHeader>
          <DialogTitle>{t(editing ? "schedules.form.editTitle" : "schedules.form.newTitle")}</DialogTitle>
          <DialogDescription className="flex gap-2">
            <ShieldCheck className="mt-0.5 size-4 shrink-0" />
            {t("schedules.form.localOnly")}
          </DialogDescription>
        </DialogHeader>

        <div className="space-y-1.5">
          <Label htmlFor="schedule-name">{t("schedules.form.name")}</Label>
          <Input
            id="schedule-name"
            value={form.name}
            maxLength={80}
            placeholder={t("schedules.form.namePlaceholder")}
            onChange={(e) => update({ name: e.target.value })}
            required
          />
        </div>

        <div className="space-y-1.5">
          <Label htmlFor="schedule-target">{t("schedules.form.target")}</Label>
          <Input
            id="schedule-target"
            className="font-mono"
            list="schedule-targets"
            value={target}
            placeholder="192.168.1.0/24"
            onChange={(e) => {
              setTargetTouched(true);
              update({ target: e.target.value });
            }}
            required
          />
          <datalist id="schedule-targets">
            {localTargets.map((s) => (
              <option key={s.cidr} value={s.cidr}>
                {s.interface}
              </option>
            ))}
          </datalist>
        </div>

        <div className="grid gap-4 sm:grid-cols-2">
          <div className="space-y-1.5">
            <Label htmlFor="schedule-kind">{t("schedules.form.kind")}</Label>
            <NativeSelect
              id="schedule-kind"
              value={form.kind}
              onChange={(e) => update({ kind: e.target.value as ScheduleKind })}
            >
              <option value="discovery">{t("schedules.kind.discovery")}</option>
              <option value="discoveryAndPorts">{t("schedules.kind.discoveryAndPorts")}</option>
            </NativeSelect>
          </div>
          {form.kind === "discoveryAndPorts" && (
            <div className="space-y-1.5">
              <Label htmlFor="schedule-ports">{t("schedules.form.ports")}</Label>
              <NativeSelect
                id="schedule-ports"
                value={form.portProfile.kind}
                onChange={(e) =>
                  update({ portProfile: e.target.value === "extended" ? { kind: "extended" } : { kind: "common" } })
                }
              >
                <option value="common">{t("scan.form.profiles.common")}</option>
                <option value="extended">{t("scan.form.profiles.extended")}</option>
                {form.portProfile.kind === "custom" && (
                  <option value="custom" disabled>
                    {t("scan.form.profiles.custom")}
                  </option>
                )}
              </NativeSelect>
            </div>
          )}
        </div>
        {form.kind === "discoveryAndPorts" && (
          <div className="flex items-center gap-2" title={t("scan.form.udpHint")}>
            <Checkbox id="schedule-udp" checked={form.udp ?? false} onCheckedChange={(v) => update({ udp: v === true })} />
            <Label htmlFor="schedule-udp" className="font-normal">
              {t("schedules.form.udp")}
            </Label>
          </div>
        )}

        <div className="grid gap-4 sm:grid-cols-3">
          <div className="space-y-1.5">
            <Label htmlFor="schedule-repeat">{t("schedules.form.repeat")}</Label>
            <NativeSelect
              id="schedule-repeat"
              value={rule.kind}
              onChange={(e) => update({ rule: switchRule(rule, e.target.value as RuleKind) })}
            >
              <option value="interval">{t("schedules.rule.interval")}</option>
              <option value="daily">{t("schedules.rule.daily")}</option>
              <option value="weekly">{t("schedules.rule.weekly")}</option>
            </NativeSelect>
          </div>
          {rule.kind === "interval" && (
            <div className="space-y-1.5">
              <Label htmlFor="schedule-hours">{t("schedules.form.hours")}</Label>
              <Input
                id="schedule-hours"
                type="number"
                min={1}
                max={168}
                value={rule.hours}
                onChange={(e) => update({ rule: { kind: "interval", hours: Number(e.target.value) } })}
                required
              />
            </div>
          )}
          {rule.kind === "weekly" && (
            <div className="space-y-1.5">
              <Label htmlFor="schedule-weekday">{t("schedules.form.weekday")}</Label>
              <NativeSelect
                id="schedule-weekday"
                value={rule.weekday}
                onChange={(e) => update({ rule: { ...rule, weekday: Number(e.target.value) } })}
              >
                {WEEKDAYS.map((d) => (
                  <option key={d} value={d}>
                    {weekdayName(d, t)}
                  </option>
                ))}
              </NativeSelect>
            </div>
          )}
          {rule.kind !== "interval" && (
            <div className="space-y-1.5">
              <Label htmlFor="schedule-time">{t("schedules.form.time")}</Label>
              <Input
                id="schedule-time"
                type="time"
                value={timeText(rule.hour, rule.minute)}
                onChange={(e) => {
                  const time = parseTime(e.target.value);
                  if (time) update({ rule: { ...rule, ...time } });
                }}
                required
              />
            </div>
          )}
        </div>

        <p className="text-xs text-muted-foreground">{t("schedules.form.runsWhileOpen")}</p>

        {save.error != null && <ErrorAlert error={save.error} />}

        <DialogFooter>
          <Button type="button" variant="outline" onClick={onClose}>
            {t("schedules.form.cancel")}
          </Button>
          <Button type="submit" disabled={save.isPending}>
            {t("schedules.form.save")}
          </Button>
        </DialogFooter>
      </form>
    </DialogContent>
  );
}
