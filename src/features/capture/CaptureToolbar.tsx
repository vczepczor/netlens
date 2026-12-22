import { useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { Link } from "react-router";
import { Download, FolderOpen, Info, Loader2, Play, Square, Trash2, TriangleAlert } from "lucide-react";
import { useTranslation } from "react-i18next";

import { ErrorAlert } from "@/components/ErrorAlert";
import { NativeSelect } from "@/components/NativeSelect";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { formatBytes, formatElapsed } from "@/features/capture/format";
import { commands, type CaptureInterface } from "@/lib/bindings";
import { useCaptureStore } from "@/lib/capture";
import { EXTENDED_MODE_ANCHOR } from "@/lib/privilege";
import { usePrivilegeStatus } from "@/lib/queries";

/** Snapshot length: whole Ethernet / jumbo frames. */
const SNAPLEN = 65_535;

/** Capture (BPF) filter presets; the labels are translated. */
const CAPTURE_PRESETS = [
  { key: "dns", filter: "port 53" },
  { key: "web", filter: "tcp port 80 or tcp port 443" },
  { key: "arp", filter: "arp" },
  { key: "icmp", filter: "icmp or icmp6" },
  { key: "noRdp", filter: "not port 3389" },
] as const;

export function CaptureToolbar() {
  const { t } = useTranslation();
  const privilege = usePrivilegeStatus();
  const live = privilege.data?.capture.state === "available";

  const phase = useCaptureStore((s) => s.phase);
  const rowCount = useCaptureStore((s) => s.rows.length);
  const openFile = useCaptureStore((s) => s.openFile);
  const clear = useCaptureStore((s) => s.clear);
  const busy = phase !== "idle";

  const exportMutation = useMutation({ mutationFn: () => commands.exportCapture() });

  return (
    <Card className="py-3">
      <CardContent className="space-y-2 px-3">
        <div className="flex flex-wrap items-end gap-2">
          {live ? (
            <LiveControls />
          ) : (
            <p className="flex flex-1 items-center gap-2 text-sm text-muted-foreground">
              <Info className="size-4 shrink-0" />
              <span>
                {privilege.isLoading ? t("capture.toolbar.checking") : t("capture.toolbar.needsExtended")}{" "}
                {!privilege.isLoading && (
                  <Link
                    to={{ pathname: "/settings", hash: EXTENDED_MODE_ANCHOR }}
                    className="text-primary underline-offset-4 hover:underline"
                  >
                    {t("capture.toolbar.extendedHow")}
                  </Link>
                )}
              </span>
            </p>
          )}
          <div className="ml-auto flex flex-wrap gap-2">
            <Button variant="outline" onClick={() => void openFile()} disabled={busy}>
              {phase === "loading" ? <Loader2 className="animate-spin" /> : <FolderOpen />}
              {t("capture.toolbar.open")}
            </Button>
            <Button
              variant="outline"
              onClick={() => exportMutation.mutate()}
              disabled={busy || rowCount === 0 || exportMutation.isPending}
            >
              {exportMutation.isPending ? <Loader2 className="animate-spin" /> : <Download />}
              {t("capture.toolbar.export")}
            </Button>
            <Button variant="outline" onClick={() => void clear()} disabled={busy || rowCount === 0}>
              <Trash2 />
              {t("capture.toolbar.clear")}
            </Button>
          </div>
        </div>
        <StatusLine />
        {exportMutation.data && (
          <p className="text-sm text-emerald-700 dark:text-emerald-400" role="status">
            {t("capture.toolbar.exported", {
              file: exportMutation.data.fileName,
              count: exportMutation.data.packets,
            })}
          </p>
        )}
        {exportMutation.error != null && <ErrorAlert error={exportMutation.error} />}
      </CardContent>
    </Card>
  );
}

function interfaceLabel(i: CaptureInterface, t: (key: "capture.toolbar.anyInterface") => string): string {
  const name = i.kind === "any" ? t("capture.toolbar.anyInterface") : i.label;
  return i.ipv4.length > 0 ? `${name} (${i.ipv4.join(", ")})` : name;
}

/** Interface, capture filter, promiscuous / monitor mode, Start / Stop. */
function LiveControls() {
  const { t } = useTranslation();
  const phase = useCaptureStore((s) => s.phase);
  const startLive = useCaptureStore((s) => s.startLive);
  const stop = useCaptureStore((s) => s.stop);
  const interfaces = useQuery({
    queryKey: ["captureInterfaces"],
    queryFn: () => commands.captureInterfaces(),
    staleTime: 60_000,
    retry: false,
  });
  const [chosen, setDevice] = useState("");
  const [filter, setFilter] = useState("");
  const [promiscuous, setPromiscuous] = useState(false);
  const [monitorWanted, setMonitor] = useState(false);
  const [starting, setStarting] = useState(false);
  // Until the user picks one: the interface of the default route.
  const list = interfaces.data ?? [];
  const device = chosen || (list.find((i) => i.isDefault) ?? list[0])?.device || "";
  // Monitor mode only where the driver reports it (mostly Linux Wi-Fi cards).
  const canMonitor = list.find((i) => i.device === device)?.monitor ?? false;
  const monitor = canMonitor && monitorWanted;

  const recording = phase === "recording";

  async function start() {
    setStarting(true);
    try {
      await startLive({
        device,
        snaplen: SNAPLEN,
        promiscuous,
        monitor,
        filter: filter.trim() || null,
      });
    } finally {
      setStarting(false);
    }
  }

  return (
    <>
      <div className="grid gap-1">
        <Label htmlFor="capture-interface" className="text-xs text-muted-foreground">
          {t("capture.toolbar.interface")}
        </Label>
        <NativeSelect
          id="capture-interface"
          className="w-64"
          value={device}
          onChange={(e) => setDevice(e.target.value)}
          disabled={recording || !interfaces.data}
        >
          {interfaces.data?.map((i) => (
            <option key={i.device} value={i.device} title={i.description}>
              {interfaceLabel(i, t)}
            </option>
          ))}
        </NativeSelect>
      </div>
      <div className="grid gap-1">
        <Label htmlFor="capture-bpf" className="text-xs text-muted-foreground">
          {t("capture.toolbar.captureFilter")}
        </Label>
        <Input
          id="capture-bpf"
          className="h-8 w-56 font-mono"
          list="capture-bpf-presets"
          placeholder={t("capture.toolbar.captureFilterPlaceholder")}
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
          disabled={recording}
          spellCheck={false}
        />
        <datalist id="capture-bpf-presets">
          {CAPTURE_PRESETS.map((p) => (
            <option key={p.key} value={p.filter}>
              {t(`capture.presets.${p.key}`)}
            </option>
          ))}
        </datalist>
      </div>
      <div className="flex h-8 items-center gap-2">
        <Checkbox
          id="capture-promiscuous"
          checked={promiscuous}
          disabled={recording}
          onCheckedChange={(v) => setPromiscuous(v === true)}
        />
        <Label htmlFor="capture-promiscuous" className="font-normal">
          {t("capture.toolbar.promiscuous")}
        </Label>
      </div>
      {canMonitor && (
        <div className="flex h-8 items-center gap-2">
          <Checkbox
            id="capture-monitor"
            checked={monitor}
            disabled={recording}
            onCheckedChange={(v) => setMonitor(v === true)}
          />
          <Label htmlFor="capture-monitor" className="font-normal">
            {t("capture.toolbar.monitor")}
          </Label>
        </div>
      )}
      {recording ? (
        <Button variant="destructive" onClick={stop}>
          <Square />
          {t("capture.toolbar.stop")}
        </Button>
      ) : (
        <Button onClick={() => void start()} disabled={!device || starting || phase !== "idle"}>
          {starting ? <Loader2 className="animate-spin" /> : <Play />}
          {t("capture.toolbar.start")}
        </Button>
      )}
      {promiscuous && !recording && (
        <p className="flex basis-full items-center gap-2 text-xs text-amber-700 dark:text-amber-400">
          <TriangleAlert className="size-3.5 shrink-0" />
          {t("capture.toolbar.promiscuousWarning")}
        </p>
      )}
      {monitor && !recording && (
        <p
          className="flex basis-full items-center gap-2 text-xs text-amber-700 dark:text-amber-400"
          data-testid="capture-monitor-warning"
        >
          <TriangleAlert className="size-3.5 shrink-0" />
          {t("capture.toolbar.monitorWarning")}
        </p>
      )}
      {interfaces.error != null && (
        <div className="basis-full">
          <ErrorAlert error={interfaces.error} />
        </div>
      )}
    </>
  );
}

/** Where the packets come from, counters and why recording stopped. */
function StatusLine() {
  const { t } = useTranslation();
  const phase = useCaptureStore((s) => s.phase);
  const info = useCaptureStore((s) => s.info);
  const stats = useCaptureStore((s) => s.stats);
  const stopReason = useCaptureStore((s) => s.stopReason);
  const rowCount = useCaptureStore((s) => s.rows.length);

  if (phase === "idle" && rowCount === 0 && !info) {
    return <p className="text-sm text-muted-foreground">{t("capture.status.empty")}</p>;
  }
  const origin = info?.origin;
  return (
    <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-sm" data-testid="capture-status">
      {phase === "recording" && (
        <Badge className="gap-1.5 bg-red-600 text-white">
          <span className="size-2 animate-pulse rounded-full bg-white" />
          {t("capture.status.recording")}
        </Badge>
      )}
      {phase === "loading" && <Badge variant="secondary">{t("capture.status.loading")}</Badge>}
      {origin && (
        <span className="text-muted-foreground">
          {origin.kind === "file"
            ? t("capture.status.file", { name: origin.name })
            : t("capture.status.interface", { name: origin.interface })}
          {origin.kind === "live" && origin.promiscuous && ` · ${t("capture.status.promiscuous")}`}
          {origin.kind === "live" && origin.monitor && ` · ${t("capture.status.monitor")}`}
          {origin.kind === "live" && origin.filter && ` · ${origin.filter}`}
          {info && ` · ${info.linkName}`}
        </span>
      )}
      <span>{t("capture.status.packets", { count: stats?.packets ?? info?.packets ?? rowCount })}</span>
      <span>{formatBytes(stats?.bytes ?? info?.bytes ?? 0)}</span>
      {stats && phase === "recording" && <span>{formatElapsed(stats.elapsed)}</span>}
      {stats && stats.dropped + stats.ifDropped > 0 && (
        <span className="text-amber-700 dark:text-amber-400">
          {t("capture.status.dropped", { count: stats.dropped + stats.ifDropped })}
        </span>
      )}
      {phase === "idle" && (stopReason === "packetLimit" || stopReason === "memoryLimit") && (
        <span className="text-amber-700 dark:text-amber-400">{t(`capture.status.stop.${stopReason}`)}</span>
      )}
      {info?.notes.truncated && (
        <span className="text-amber-700 dark:text-amber-400">{t("capture.status.truncated")}</span>
      )}
      {info && info.notes.skipped > 0 && (
        <span className="text-amber-700 dark:text-amber-400">
          {t("capture.status.skipped", { count: info.notes.skipped })}
        </span>
      )}
    </div>
  );
}
