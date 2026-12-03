import { useMemo, useState } from "react";
import { ArrowLeft, FileDown, Trash2 } from "lucide-react";
import { useTranslation } from "react-i18next";
import { Link, useNavigate, useParams, useSearchParams } from "react-router";

import { ErrorAlert } from "@/components/ErrorAlert";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { DevicesTable } from "@/features/devices/DevicesTable";
import { FindingsTable } from "@/features/findings/FindingsTable";
import { DeleteScanDialog } from "@/features/history/DeleteScanDialog";
import { ScanChanges } from "@/features/history/ScanChanges";
import { ScanKindLabel } from "@/features/history/ScanKindLabel";
import { ScanStatusBadge } from "@/features/history/ScanStatusBadge";
import { HostServices } from "@/features/scan/HostServices";
import { useLastDiscovery } from "@/lib/discovery";
import { formatDateTime, scanDuration, useScanDetail } from "@/lib/history";
import { groupByHost } from "@/lib/portscan";
import { useSecurityRules } from "@/lib/security";

/** One scan from the history with everything it found. */
export function ScanDetailPage() {
  const { t, i18n } = useTranslation();
  const navigate = useNavigate();
  const scanId = Number(useParams().scanId);
  const detail = useScanDetail(scanId);
  const discovery = useLastDiscovery();
  const rules = useSecurityRules();
  const [deleting, setDeleting] = useState(false);
  const [searchParams, setSearchParams] = useSearchParams();
  const tab = searchParams.get("tab") === "changes" ? "changes" : "results";

  const names = useMemo(
    () => new Map((discovery.data?.hosts ?? []).map((h) => [h.ip, h.displayName])),
    [discovery.data],
  );
  const groups = useMemo(() => groupByHost(detail.data?.services ?? []), [detail.data]);

  const back = (
    <Button asChild variant="ghost" size="sm">
      <Link to="/history">
        <ArrowLeft /> {t("history.back")}
      </Link>
    </Button>
  );

  if (detail.error != null) {
    return (
      <div className="space-y-4">
        {back}
        <ErrorAlert error={detail.error} />
      </div>
    );
  }
  if (detail.data === null) {
    return (
      <div className="space-y-4">
        {back}
        <p className="text-sm text-muted-foreground">{t("history.notFound")}</p>
      </div>
    );
  }
  if (!detail.data) return back;

  const { scan, hosts, services, findings } = detail.data;
  const duration = scanDuration(scan);

  return (
    <div className="space-y-6">
      {back}
      <Card>
        <CardHeader>
          <CardTitle className="flex flex-wrap items-center gap-3">
            <ScanKindLabel kind={scan.kind} />
            <span className="font-mono text-base">{scan.target}</span>
            <ScanStatusBadge status={scan.status} />
            <div className="ml-auto flex gap-2">
              {scan.status !== "running" && scan.kind !== "upnp" && (
                <Button asChild variant="outline" size="sm">
                  <Link to={`/reports?scan=${scan.id}`}>
                    <FileDown /> {t("reports.exportScan")}
                  </Link>
                </Button>
              )}
              <Button
                variant="outline"
                size="sm"
                disabled={scan.status === "running"}
                onClick={() => setDeleting(true)}
              >
                <Trash2 /> {t("history.delete.action")}
              </Button>
            </div>
          </CardTitle>
          <CardDescription>
            {t("history.detail.started", { date: formatDateTime(scan.startedMs, i18n.language) })}
            {duration && ` · ${t("history.detail.duration", { duration })}`}
          </CardDescription>
        </CardHeader>
      </Card>

      <Tabs
        value={tab}
        onValueChange={(value) => setSearchParams(value === "changes" ? { tab: "changes" } : {}, { replace: true })}
      >
        <TabsList>
          <TabsTrigger value="results">{t("history.tabs.results")}</TabsTrigger>
          {/* Router checks mark new mappings themselves (Router and UPnP card). */}
          {scan.kind !== "upnp" && <TabsTrigger value="changes">{t("history.tabs.changes")}</TabsTrigger>}
        </TabsList>
        <TabsContent value="changes" className="pt-4">
          <ScanChanges key={scan.id} scan={scan} />
        </TabsContent>
        <TabsContent value="results" className="space-y-6 pt-4">
          {scan.kind === "discovery" && (
            <section className="space-y-3">
              <h2 className="text-lg font-semibold">{t("history.detail.devices", { count: hosts.length })}</h2>
              {hosts.length === 0 ? (
                <p className="text-sm text-muted-foreground">{t("history.detail.noDevices")}</p>
              ) : (
                <Card className="py-0">
                  <CardContent className="px-0">
                    <DevicesTable hosts={hosts} />
                  </CardContent>
                </Card>
              )}
            </section>
          )}

          {scan.kind === "ports" && (
            <section className="space-y-3">
              <h2 className="text-lg font-semibold">{t("history.detail.ports", { count: services.length })}</h2>
              {groups.length === 0 ? (
                <p className="text-sm text-muted-foreground">{t("history.detail.noPorts")}</p>
              ) : (
                <div className="space-y-4">
                  {groups.map(([ip, list]) => (
                    <HostServices key={ip} ip={ip} name={names.get(ip)} services={list} />
                  ))}
                </div>
              )}
            </section>
          )}

          {scan.kind !== "discovery" && (
            <section className="space-y-3">
              <h2 className="text-lg font-semibold">{t("history.detail.findings", { count: findings.length })}</h2>
              <p className="text-sm text-muted-foreground">{t("history.detail.findingsHint")}</p>
              {findings.length > 0 && (
                <Card className="py-0">
                  <CardContent className="px-0">
                    <FindingsTable findings={findings} rules={rules.data} names={names} />
                  </CardContent>
                </Card>
              )}
            </section>
          )}

        </TabsContent>
      </Tabs>

      <DeleteScanDialog
        scan={deleting ? scan : null}
        onClose={() => setDeleting(false)}
        onDeleted={() => void navigate("/history")}
      />
    </div>
  );
}
