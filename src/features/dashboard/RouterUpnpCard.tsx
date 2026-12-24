import { CheckCircle2, Info, Loader2, Router } from "lucide-react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardAction, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { SeverityBadge } from "@/features/findings/SeverityBadge";
import type { Host, PortMapping, RouterUpnp, UpnpCheck } from "@/lib/bindings";
import { useLastDiscovery } from "@/lib/discovery";
import { errorMessage } from "@/lib/errors";
import { formatDateTime } from "@/lib/history";
import { useFindings } from "@/lib/security";
import { RISKY_MAPPING_RULE, leaseParts, mappingFinding, useLastUpnpCheck, useUpnpCheck } from "@/lib/upnp";

function Lease({ seconds }: { seconds: number }) {
  const { t } = useTranslation();
  const parts = leaseParts(seconds);
  if (!parts) return <>{t("upnp.lease.permanent")}</>;
  return <>{parts.hours > 0 ? t("upnp.lease.hours", parts) : t("upnp.lease.minutes", parts)}</>;
}

function MappingsTable({ router, hosts }: { router: RouterUpnp; hosts: Host[] }) {
  const { t } = useTranslation();
  const findings = useFindings(false);
  const deviceName = (ip: string) => {
    const host = hosts.find((h) => h.ip === ip);
    return host?.displayName ?? host?.vendor ?? null;
  };

  return (
    <Table>
      <TableHeader>
        <TableRow>
          <TableHead>{t("upnp.col.external")}</TableHead>
          <TableHead>{t("upnp.col.device")}</TableHead>
          <TableHead>{t("upnp.col.description")}</TableHead>
          <TableHead>{t("upnp.col.lease")}</TableHead>
          <TableHead>{t("upnp.col.risk")}</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {router.mappings.map((m: PortMapping) => {
          const finding = mappingFinding(findings.data, router.routerIp, m);
          const name = deviceName(m.internalClient);
          return (
            <TableRow key={`${m.protocol}-${m.externalPort}`} data-testid="upnp-mapping">
              <TableCell className="font-mono text-xs">
                {m.protocol} {m.externalPort}
              </TableCell>
              <TableCell>
                <div className="font-mono text-xs">
                  {m.internalClient}:{m.internalPort}
                </div>
                {name && <div className="text-xs text-muted-foreground">{name}</div>}
              </TableCell>
              <TableCell className="max-w-48 truncate text-sm" title={m.description}>
                {m.description || "—"}
              </TableCell>
              <TableCell className="text-sm">
                <Lease seconds={m.leaseSeconds} />
              </TableCell>
              <TableCell className="space-x-1">
                {finding && <SeverityBadge severity={finding.severity} />}
                {finding?.ruleId === RISKY_MAPPING_RULE && (
                  <Badge variant="destructive">{t("upnp.badge.risky")}</Badge>
                )}
                {m.isNew && <Badge>{t("upnp.badge.new")}</Badge>}
                {!m.enabled && <Badge variant="outline">{t("upnp.badge.disabled")}</Badge>}
              </TableCell>
            </TableRow>
          );
        })}
      </TableBody>
    </Table>
  );
}

function Result({ check }: { check: UpnpCheck }) {
  const { t, i18n } = useTranslation();
  const discovery = useLastDiscovery();
  const r = check.router;

  if (!r.found && !r.complete) {
    return (
      <p className="flex items-start gap-2 text-sm text-warning" data-testid="upnp-unreadable">
        <Info className="mt-0.5 size-4 shrink-0" />
        {t("upnp.unreadable")}
      </p>
    );
  }
  if (!r.found) {
    return (
      <p className="flex items-start gap-2 text-sm" data-testid="upnp-not-found">
        <CheckCircle2 className="mt-0.5 size-4 shrink-0 text-success" />
        {t("upnp.notFound")}
      </p>
    );
  }

  return (
    <div className="space-y-3">
      <dl className="grid grid-cols-[auto_1fr] gap-x-6 gap-y-1 text-sm">
        <dt className="text-muted-foreground">{t("upnp.router")}</dt>
        <dd>
          <span className="font-mono">{r.routerIp}</span>
          {(r.model ?? r.name) && <span className="text-muted-foreground"> · {r.model ?? r.name}</span>}
        </dd>
        <dt className="text-muted-foreground">{t("upnp.wan")}</dt>
        <dd>{t(`upnp.nat.${r.nat}`)}</dd>
        <dt className="text-muted-foreground">{t("upnp.checked")}</dt>
        <dd>{formatDateTime(check.checkedMs, i18n.language)}</dd>
      </dl>

      {(r.nat === "private" || r.nat === "cgnat") && (
        <p className="flex items-start gap-2 text-sm text-muted-foreground" data-testid="upnp-double-nat">
          <Info className="mt-0.5 size-4 shrink-0" />
          {t("upnp.doubleNat")}
        </p>
      )}
      {r.nat === "unknown" && (
        <p className="flex items-start gap-2 text-sm text-muted-foreground" data-testid="upnp-wan-unknown">
          <Info className="mt-0.5 size-4 shrink-0" />
          {t("upnp.wanUnknown")}
        </p>
      )}

      {r.mappings.length === 0 ? (
        <p className="flex items-start gap-2 text-sm" data-testid="upnp-no-mappings">
          <CheckCircle2 className="mt-0.5 size-4 shrink-0 text-success" />
          {t("upnp.noMappings")}
        </p>
      ) : (
        <>
          <MappingsTable router={r} hosts={discovery.data?.hosts ?? []} />
          <p className="text-sm text-muted-foreground">
            {t("upnp.advice")}{" "}
            <Link to="/findings" className="text-primary underline-offset-4 hover:underline">
              {t("upnp.toFindings")}
            </Link>
          </p>
        </>
      )}
      {!r.complete && <p className="text-sm text-warning">{t("upnp.incomplete")}</p>}
    </div>
  );
}

/** "Router and UPnP" on the first screen: which ports programs opened on the router. */
export function RouterUpnpCard() {
  const { t } = useTranslation();
  const last = useLastUpnpCheck();
  const check = useUpnpCheck();

  return (
    <Card className="max-w-2xl" data-testid="upnp-card">
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <Router className="size-4" />
          {t("upnp.title")}
        </CardTitle>
        <CardAction>
          <Button size="sm" variant="outline" onClick={() => void check.run()} disabled={check.running}>
            {check.running && <Loader2 className="animate-spin" />}
            {check.running ? t("upnp.checking") : t("upnp.check")}
          </Button>
        </CardAction>
      </CardHeader>
      <CardContent className="space-y-3">
        {check.error != null && <p className="text-sm text-destructive">{errorMessage(check.error, t)}</p>}
        {last.data ? (
          <Result check={last.data} />
        ) : (
          !last.isPending && <p className="text-sm text-muted-foreground">{t("upnp.intro")}</p>
        )}
      </CardContent>
    </Card>
  );
}
