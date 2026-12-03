import { useState } from "react";
import { History, MonitorSmartphone, Radar, Trash2 } from "lucide-react";
import { useTranslation } from "react-i18next";
import { Link, useNavigate } from "react-router";

import { ErrorAlert } from "@/components/ErrorAlert";
import { NativeSelect } from "@/components/NativeSelect";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { DeleteScanDialog } from "@/features/history/DeleteScanDialog";
import { ScanKindLabel } from "@/features/history/ScanKindLabel";
import { ScanStatusBadge } from "@/features/history/ScanStatusBadge";
import { ScheduledScans } from "@/features/history/ScheduledScans";
import type { ScanRecord } from "@/lib/bindings";
import { SCAN_KINDS, formatDateTime, scanDuration, useScanHistory, type ScanKind } from "@/lib/history";

export function HistoryPage() {
  const { t, i18n } = useTranslation();
  const navigate = useNavigate();
  const [kind, setKind] = useState<ScanKind | "all">("all");
  const [toDelete, setToDelete] = useState<ScanRecord | null>(null);

  const history = useScanHistory(kind === "all" ? null : kind);
  const scans = history.data?.pages.flat() ?? [];

  return (
    <div className="space-y-6">
      <header className="space-y-1">
        <h1 className="text-2xl font-semibold tracking-tight">{t("history.title")}</h1>
        <p className="text-muted-foreground">{t("history.subtitle")}</p>
      </header>

      <ScheduledScans />

      <div className="flex flex-wrap items-end gap-4">
        <div className="space-y-1.5">
          <Label htmlFor="filter-kind">{t("history.filters.kind")}</Label>
          <NativeSelect
            id="filter-kind"
            className="w-52"
            value={kind}
            onChange={(e) => setKind(e.target.value as ScanKind | "all")}
          >
            <option value="all">{t("history.filters.all")}</option>
            {SCAN_KINDS.map((k) => (
              <option key={k} value={k}>
                {t(`history.kind.${k}`)}
              </option>
            ))}
          </NativeSelect>
        </div>
      </div>

      {history.error != null && <ErrorAlert error={history.error} />}

      {history.data && scans.length === 0 ? (
        <Card>
          <CardContent className="flex flex-col items-center gap-3 py-10 text-center">
            <History className="size-10 text-muted-foreground" />
            <p className="font-medium">{t("history.empty")}</p>
            <p className="max-w-md text-sm text-muted-foreground">{t("history.emptyHint")}</p>
            <div className="flex gap-2">
              <Button asChild variant="outline">
                <Link to="/devices">
                  <MonitorSmartphone /> {t("nav.devices")}
                </Link>
              </Button>
              <Button asChild variant="outline">
                <Link to="/scan">
                  <Radar /> {t("nav.scan")}
                </Link>
              </Button>
            </div>
          </CardContent>
        </Card>
      ) : (
        scans.length > 0 && (
          <Card className="py-0">
            <CardContent className="px-0">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t("history.columns.kind")}</TableHead>
                    <TableHead>{t("history.columns.target")}</TableHead>
                    <TableHead>{t("history.columns.started")}</TableHead>
                    <TableHead>{t("history.columns.duration")}</TableHead>
                    <TableHead>{t("history.columns.status")}</TableHead>
                    <TableHead className="text-right">{t("history.columns.devices")}</TableHead>
                    <TableHead className="text-right">{t("history.columns.ports")}</TableHead>
                    <TableHead className="text-right">{t("history.columns.findings")}</TableHead>
                    <TableHead className="w-10">
                      <span className="sr-only">{t("history.columns.actions")}</span>
                    </TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {scans.map(({ scan, hostCount, serviceCount, findingCount }) => (
                    <TableRow
                      key={scan.id}
                      className="cursor-pointer"
                      data-testid={`scan-row-${scan.id}`}
                      onClick={() => void navigate(`/history/${scan.id}`)}
                    >
                      <TableCell>
                        <ScanKindLabel kind={scan.kind} />
                      </TableCell>
                      <TableCell className="font-mono text-xs">{scan.target}</TableCell>
                      <TableCell className="text-xs">{formatDateTime(scan.startedMs, i18n.language)}</TableCell>
                      <TableCell className="text-xs">
                        {scanDuration(scan) ?? "—"}
                      </TableCell>
                      <TableCell>
                        <ScanStatusBadge status={scan.status} />
                      </TableCell>
                      <TableCell className="text-right tabular-nums">{hostCount}</TableCell>
                      <TableCell className="text-right tabular-nums">
                        {scan.kind === "ports" ? serviceCount : "—"}
                      </TableCell>
                      <TableCell className="text-right tabular-nums">
                        {scan.kind === "discovery" ? "—" : findingCount}
                      </TableCell>
                      <TableCell>
                        <Button
                          variant="ghost"
                          size="icon-xs"
                          aria-label={t("history.delete.action")}
                          title={t("history.delete.action")}
                          disabled={scan.status === "running"}
                          onClick={(e) => {
                            e.stopPropagation();
                            setToDelete(scan);
                          }}
                        >
                          <Trash2 />
                        </Button>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        )
      )}

      {history.hasNextPage && (
        <div className="flex justify-center">
          <Button variant="outline" onClick={() => void history.fetchNextPage()} disabled={history.isFetchingNextPage}>
            {t("history.loadMore")}
          </Button>
        </div>
      )}

      <DeleteScanDialog scan={toDelete} onClose={() => setToDelete(null)} />
    </div>
  );
}
