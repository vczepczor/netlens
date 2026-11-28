import { useState } from "react";
import { Braces, CircleCheck, FileText, FolderOpen, Loader2, Printer, SquareArrowOutUpRight, Table2 } from "lucide-react";
import { useTranslation } from "react-i18next";
import { Link, useSearchParams } from "react-router";

import { ErrorAlert } from "@/components/ErrorAlert";
import { NativeSelect } from "@/components/NativeSelect";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Label } from "@/components/ui/label";
import type { CsvDataset, ReportFormat, ReportOptions, SavedReport, ScanSummary } from "@/lib/bindings";
import { formatDateTime } from "@/lib/history";
import {
  CSV_DATASETS,
  reportLanguage,
  useExportReport,
  useOpenLastReport,
  usePrintReport,
  useReportableScans,
} from "@/lib/reports";

/** What a button produces: a saved file, or the print dialog (PDF). */
type Output = ReportFormat | "pdf";

/** Default scan: the one from `?scan=`, else the newest completed port scan, else the newest scan. */
function defaultScanId(scans: ScanSummary[], requested: number | null): number | null {
  if (requested != null && scans.some((s) => s.scan.id === requested)) return requested;
  const ports = scans.find((s) => s.scan.kind === "ports" && s.scan.status === "completed");
  return (ports ?? scans[0])?.scan.id ?? null;
}

export function ReportsPage() {
  const { t, i18n } = useTranslation();
  const [searchParams] = useSearchParams();
  const requested = searchParams.get("scan");
  const scans = useReportableScans();

  const [chosenId, setChosenId] = useState<number | null>(null);
  const [includeDiff, setIncludeDiff] = useState(true);
  const [includeInactive, setIncludeInactive] = useState(false);
  const [includeBanners, setIncludeBanners] = useState(true);
  const [redactMac, setRedactMac] = useState(false);
  const [dataset, setDataset] = useState<CsvDataset>("findings");
  const [saved, setSaved] = useState<SavedReport | null>(null);
  const [running, setRunning] = useState<Output | null>(null);

  const exportReport = useExportReport();
  const printReport = usePrintReport();
  const openLast = useOpenLastReport();

  const list = scans.data ?? [];
  const scanId = chosenId ?? defaultScanId(list, requested == null ? null : Number(requested));
  const selected = list.find((s) => s.scan.id === scanId) ?? null;
  const portsScan = selected?.scan.kind === "ports";
  // A device inventory only has the devices table.
  const csvDataset: CsvDataset = portsScan ? dataset : "devices";

  const run = (output: Output) => {
    if (scanId == null) return;
    setSaved(null);
    openLast.reset();
    exportReport.reset();
    printReport.reset();
    setRunning(output);
    const options: ReportOptions = {
      scanId,
      language: reportLanguage(i18n.language),
      includeDiff,
      includeInactiveFindings: includeInactive,
      includeBanners,
      redactMac,
    };
    const done = { onSettled: () => setRunning(null) };
    if (output === "pdf") {
      printReport.mutate(options, done);
    } else {
      exportReport.mutate(
        { options, format: output, dataset: csvDataset },
        { ...done, onSuccess: (result) => setSaved(result) },
      );
    }
  };

  const header = (
    <header className="space-y-1">
      <h1 className="text-2xl font-semibold tracking-tight">{t("reports.title")}</h1>
      <p className="text-muted-foreground">{t("reports.subtitle")}</p>
    </header>
  );

  if (scans.error != null) {
    return (
      <div className="space-y-6">
        {header}
        <ErrorAlert error={scans.error} />
      </div>
    );
  }
  if (scans.isPending) return header;
  if (list.length === 0) {
    return (
      <div className="space-y-6">
        {header}
        <Card>
          <CardHeader>
            <CardTitle>{t("reports.empty")}</CardTitle>
            <CardDescription>{t("reports.emptyHint")}</CardDescription>
          </CardHeader>
          <CardContent>
            <Button asChild>
              <Link to="/devices">{t("reports.goScan")}</Link>
            </Button>
          </CardContent>
        </Card>
      </div>
    );
  }

  const option = (id: string, label: string, hint: string, checked: boolean, onChange: (v: boolean) => void) => (
    <div className="flex items-start gap-2">
      <Checkbox id={id} className="mt-0.5" checked={checked} onCheckedChange={(v) => onChange(v === true)} />
      <div className="space-y-0.5">
        <Label htmlFor={id}>{label}</Label>
        <p className="text-xs text-muted-foreground">{hint}</p>
      </div>
    </div>
  );

  const formats: { format: Output; icon: typeof FileText }[] = [
    { format: "pdf", icon: Printer },
    { format: "html", icon: FileText },
    { format: "csv", icon: Table2 },
    { format: "json", icon: Braces },
  ];

  return (
    <div className="space-y-6">
      {header}

      <Card className="max-w-3xl">
        <CardHeader>
          <CardTitle>{t("reports.content.title")}</CardTitle>
          <CardDescription>{t("reports.content.description")}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-5">
          <div className="space-y-1.5">
            <Label htmlFor="report-scan">{t("reports.content.scan")}</Label>
            <NativeSelect
              id="report-scan"
              value={scanId ?? ""}
              onChange={(e) => {
                setChosenId(Number(e.target.value));
                setSaved(null);
              }}
            >
              {list.map(({ scan, hostCount, findingCount }) => (
                <option key={scan.id} value={scan.id}>
                  {t("reports.content.scanOption", {
                    id: scan.id,
                    kind: t(`history.kind.${scan.kind}`, { defaultValue: scan.kind }),
                    target: scan.target,
                    date: formatDateTime(scan.startedMs, i18n.language),
                    devices: hostCount,
                    findings: findingCount,
                  })}
                  {scan.status !== "completed" ? ` – ${t(`history.status.${scan.status}`)}` : ""}
                </option>
              ))}
            </NativeSelect>
            {selected && selected.scan.status !== "completed" && (
              <p className="text-xs text-amber-700 dark:text-amber-400">{t("reports.content.incomplete")}</p>
            )}
          </div>

          <div className="grid gap-4 sm:grid-cols-2">
            {option("report-diff", t("reports.options.diff"), t("reports.options.diffHint"), includeDiff, setIncludeDiff)}
            {option(
              "report-redact",
              t("reports.options.redactMac"),
              t("reports.options.redactMacHint"),
              redactMac,
              setRedactMac,
            )}
            {portsScan &&
              option(
                "report-inactive",
                t("reports.options.inactive"),
                t("reports.options.inactiveHint"),
                includeInactive,
                setIncludeInactive,
              )}
            {portsScan &&
              option(
                "report-banners",
                t("reports.options.banners"),
                t("reports.options.bannersHint"),
                includeBanners,
                setIncludeBanners,
              )}
          </div>
        </CardContent>
      </Card>

      <Card className="max-w-3xl">
        <CardHeader>
          <CardTitle>{t("reports.save.title")}</CardTitle>
          <CardDescription>{t("reports.save.description")}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="grid gap-3 sm:grid-cols-2">
            {formats.map(({ format, icon: Icon }) => (
              <div key={format} className="flex flex-col gap-2 rounded-lg border p-3">
                <div className="flex items-center gap-2 font-medium">
                  <Icon className="size-4 text-muted-foreground" />
                  {t(`reports.format.${format}.name`)}
                </div>
                <p className="flex-1 text-xs text-muted-foreground">{t(`reports.format.${format}.hint`)}</p>
                {format === "csv" && (
                  <NativeSelect
                    aria-label={t("reports.format.csv.dataset")}
                    value={csvDataset}
                    onChange={(e) => setDataset(e.target.value as CsvDataset)}
                  >
                    {CSV_DATASETS.map((d) => (
                      <option key={d} value={d} disabled={!portsScan && d !== "devices"}>
                        {t(`reports.dataset.${d}`)}
                      </option>
                    ))}
                  </NativeSelect>
                )}
                <Button
                  variant={format === "pdf" ? "default" : "outline"}
                  disabled={scanId == null || running != null}
                  onClick={() => run(format)}
                >
                  {running === format && <Loader2 className="animate-spin" />}
                  {t(`reports.format.${format}.action`)}
                </Button>
              </div>
            ))}
          </div>

          {exportReport.error != null && <ErrorAlert error={exportReport.error} />}
          {printReport.error != null && <ErrorAlert error={printReport.error} />}

          {saved && (
            <div
              role="status"
              className="flex flex-wrap items-center gap-3 rounded-lg border border-emerald-600/30 bg-emerald-600/5 p-3 text-sm"
            >
              <CircleCheck className="size-4 shrink-0 text-emerald-600" />
              <div className="min-w-0 flex-1">
                <p className="font-medium">{t("reports.saved", { file: saved.fileName })}</p>
                <p className="truncate font-mono text-xs text-muted-foreground" title={saved.path}>
                  {saved.path}
                </p>
              </div>
              <Button variant="outline" size="sm" onClick={() => openLast.mutate(false)}>
                <SquareArrowOutUpRight /> {t("reports.open")}
              </Button>
              <Button variant="outline" size="sm" onClick={() => openLast.mutate(true)}>
                <FolderOpen /> {t("reports.reveal")}
              </Button>
            </div>
          )}
          {openLast.error != null && <ErrorAlert error={openLast.error} />}

          <p className="text-xs text-muted-foreground">{t("reports.privacy")}</p>
        </CardContent>
      </Card>
    </div>
  );
}
