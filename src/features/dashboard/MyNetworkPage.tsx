import { useState } from "react";
import { Network, RefreshCw } from "lucide-react";
import { useTranslation } from "react-i18next";

import { GatewayTest } from "@/features/dashboard/GatewayTest";
import { RouterUpnpCard } from "@/features/dashboard/RouterUpnpCard";
import { SecurityTile } from "@/features/dashboard/SecurityTile";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardAction, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Label } from "@/components/ui/label";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import type { IpWithPrefix, NetInterface } from "@/lib/bindings";
import { useInterfaces } from "@/lib/diag";
import { useAppInfo } from "@/lib/queries";

const formatIps = (ips: IpWithPrefix[]) => ips.map((ip) => `${ip.address}/${ip.prefix}`);

function Field({ label, values }: { label: string; values: string[] }) {
  const { t } = useTranslation();
  return (
    <>
      <dt className="text-muted-foreground">{label}</dt>
      <dd className="font-mono text-sm break-all">
        {values.length === 0 ? t("myNetwork.none") : values.map((v) => <div key={v}>{v}</div>)}
      </dd>
    </>
  );
}

function DefaultConnection({ iface }: { iface: NetInterface }) {
  const { t } = useTranslation();
  const gateway = iface.gateway?.ipv4[0] ?? iface.gateway?.ipv6[0] ?? null;

  return (
    <Card className="max-w-2xl">
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <Network className="size-4 text-primary" />
          {t("myNetwork.defaultConnection")}
          <Badge variant="outline">{iface.displayName}</Badge>
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-4">
        <dl className="grid grid-cols-[auto_1fr] gap-x-6 gap-y-2 text-sm">
          <Field label={t("myNetwork.field.ipv4")} values={formatIps(iface.ipv4)} />
          <Field label={t("myNetwork.field.ipv6")} values={formatIps(iface.ipv6)} />
          <Field
            label={t("myNetwork.field.gateway")}
            values={[...(iface.gateway?.ipv4 ?? []), ...(iface.gateway?.ipv6 ?? [])]}
          />
          <Field label={t("myNetwork.field.dns")} values={iface.dnsServers} />
          <Field label={t("myNetwork.field.mac")} values={iface.mac ? [iface.mac] : []} />
          <Field label={t("myNetwork.field.type")} values={[iface.kind]} />
        </dl>
        {gateway && <GatewayTest gateway={gateway} />}
      </CardContent>
    </Card>
  );
}

function OtherInterfaces({ interfaces }: { interfaces: NetInterface[] }) {
  const { t } = useTranslation();
  const [showAll, setShowAll] = useState(false);
  const visible = showAll ? interfaces : interfaces.filter((i) => i.isUp && !i.isLoopback);

  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("myNetwork.otherInterfaces")}</CardTitle>
        <CardAction className="flex items-center gap-2">
          <Checkbox
            id="show-inactive"
            checked={showAll}
            onCheckedChange={(v) => setShowAll(v === true)}
          />
          <Label htmlFor="show-inactive" className="text-sm font-normal">
            {t("myNetwork.showInactive")}
          </Label>
        </CardAction>
      </CardHeader>
      <CardContent>
        {visible.length === 0 ? (
          <p className="text-sm text-muted-foreground">{t("myNetwork.noOther")}</p>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{t("myNetwork.field.interface")}</TableHead>
                <TableHead>{t("myNetwork.field.type")}</TableHead>
                <TableHead>{t("myNetwork.field.ipv4")}</TableHead>
                <TableHead>{t("myNetwork.field.status")}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {visible.map((i) => (
                <TableRow key={`${i.index}-${i.name}`}>
                  <TableCell className="font-medium">{i.displayName}</TableCell>
                  <TableCell className="text-muted-foreground">{i.kind}</TableCell>
                  <TableCell className="font-mono text-xs">
                    {formatIps(i.ipv4).join(", ") || t("myNetwork.none")}
                  </TableCell>
                  <TableCell>
                    <Badge variant={i.isUp ? "secondary" : "outline"}>
                      {i.isUp ? t("myNetwork.up") : t("myNetwork.down")}
                    </Badge>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </CardContent>
    </Card>
  );
}

/** First screen: this computer's connections. */
export function MyNetworkPage() {
  const { t } = useTranslation();
  const { data, isPending, isError, refetch, isFetching } = useInterfaces();
  const appInfo = useAppInfo();
  const defaultIface = data?.find((i) => i.isDefault && i.isUp) ?? null;
  const others = data?.filter((i) => i !== defaultIface) ?? [];

  return (
    <div className="space-y-6">
      <header className="flex items-start justify-between gap-4">
        <div className="space-y-1">
          <h1 className="text-2xl font-semibold tracking-tight">{t("myNetwork.title")}</h1>
          <p className="text-muted-foreground">{t("myNetwork.subtitle")}</p>
        </div>
        <Button variant="outline" size="sm" onClick={() => void refetch()} disabled={isFetching}>
          <RefreshCw className={isFetching ? "animate-spin" : undefined} />
          {t("myNetwork.refresh")}
        </Button>
      </header>

      {isPending && <p className="text-sm text-muted-foreground">{t("myNetwork.loading")}</p>}
      {isError && <p className="text-sm text-destructive">{t("myNetwork.loadError")}</p>}

      {data &&
        (defaultIface ? (
          <DefaultConnection iface={defaultIface} />
        ) : (
          <p className="text-sm text-muted-foreground">{t("myNetwork.noDefault")}</p>
        ))}
      <SecurityTile />
      <RouterUpnpCard />
      {data && <OtherInterfaces interfaces={others} />}

      {appInfo.data && (
        <p className="text-xs text-muted-foreground" data-testid="app-footer">
          {t("app.footer", { version: appInfo.data.version, os: appInfo.data.os })}
        </p>
      )}
    </div>
  );
}
