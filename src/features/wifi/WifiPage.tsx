import { useMemo, useState } from "react";
import { Bar, BarChart, CartesianGrid, Cell, XAxis, YAxis } from "recharts";
import { Info, Lightbulb, Loader2, RefreshCw, Wifi, WifiOff } from "lucide-react";
import { useTranslation } from "react-i18next";

import { ErrorAlert } from "@/components/ErrorAlert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { ChartContainer, ChartTooltip, ChartTooltipContent, type ChartConfig } from "@/components/ui/chart";
import { Checkbox } from "@/components/ui/checkbox";
import { Label } from "@/components/ui/label";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { SeverityBadge } from "@/features/findings/SeverityBadge";
import type { ChannelUsage, WifiAdapter, WifiAdvice, WifiBand, WifiNetwork, WifiScan } from "@/lib/bindings";
import { errorCode, errorMessage } from "@/lib/errors";
import { cn } from "@/lib/utils";
import {
  BAND_LABEL,
  SECURITY_CLASS,
  groupBySsid,
  sortNetworks,
  useWifiRefresh,
  useWifiScan,
  type NetworkSort,
} from "@/lib/wifi";

/** Nearby Wi-Fi networks, channel usage and advice for the own network. */
export function WifiPage() {
  const { t } = useTranslation();
  const scan = useWifiScan();
  const refresh = useWifiRefresh();
  const data = refresh.data ?? scan.data;
  const error = refresh.error ?? scan.error;

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-end justify-between gap-3">
        <div className="space-y-1">
          <h1 className="text-2xl font-semibold tracking-tight">{t("wifi.title")}</h1>
          <p className="text-muted-foreground">{t("wifi.subtitle")}</p>
        </div>
        <Button onClick={() => refresh.mutate()} disabled={refresh.isPending || scan.isLoading}>
          {refresh.isPending ? <Loader2 className="animate-spin" /> : <RefreshCw />}
          {t(refresh.isPending ? "wifi.scanning" : "wifi.refresh")}
        </Button>
      </header>

      {scan.isLoading && <p className="text-sm text-muted-foreground">{t("wifi.loading")}</p>}
      {error != null && !data && errorCode(error) === "wifi.no_adapter" && (
        <Card>
          <CardContent className="flex items-center gap-3 py-6 text-sm">
            <WifiOff className="size-5 text-muted-foreground" />
            {errorMessage(error, t)}
          </CardContent>
        </Card>
      )}
      {error != null && !data && errorCode(error) !== "wifi.no_adapter" && <ErrorAlert error={error} />}
      {data && <ScanResult scan={data} />}

      <p className="flex items-center gap-2 text-xs text-muted-foreground">
        <Info className="size-3.5 shrink-0" />
        {t("wifi.passiveNote")}
      </p>
    </div>
  );
}

function ScanResult({ scan }: { scan: WifiScan }) {
  const { t } = useTranslation();
  return (
    <>
      <div className="grid gap-4 lg:grid-cols-2">
        {scan.adapters.map((a) => (
          <ConnectionCard key={a.name} adapter={a} networks={scan.networks} />
        ))}
        <AdviceCard advice={scan.advice} connected={scan.networks.some((n) => n.connected)} />
      </div>
      <ChannelsCard channels={scan.channels} />
      <NetworksCard networks={scan.networks} />
      {!scan.refreshed && <p className="text-xs text-muted-foreground">{t("wifi.cachedNote")}</p>}
    </>
  );
}

function ConnectionCard({ adapter, networks }: { adapter: WifiAdapter; networks: WifiNetwork[] }) {
  const { t } = useTranslation();
  const conn = adapter.connection;
  const own = networks.find((n) => n.connected && n.bssid === conn?.bssid);
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <Wifi className="size-4" />
          {adapter.name}
        </CardTitle>
        <CardDescription>{conn ? t("wifi.connected") : t("wifi.notConnected")}</CardDescription>
      </CardHeader>
      {conn && (
        <CardContent>
          <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm" data-testid="wifi-connection">
            <dt className="text-muted-foreground">SSID</dt>
            <dd className="font-medium">{conn.ssid ?? t("wifi.hidden")}</dd>
            <dt className="text-muted-foreground">BSSID</dt>
            <dd className="font-mono">{conn.bssid ?? "–"}</dd>
            {conn.signalPercent != null && (
              <>
                <dt className="text-muted-foreground">{t("wifi.columns.signal")}</dt>
                <dd>
                  {conn.signalPercent} %{own ? ` (${own.rssiDbm} dBm)` : ""}
                </dd>
              </>
            )}
            {own && (
              <>
                <dt className="text-muted-foreground">{t("wifi.columns.channel")}</dt>
                <dd>
                  {own.band ? BAND_LABEL[own.band] : ""} · {own.channel ?? "?"}
                  {own.generation ? ` · ${own.generation}` : ""}
                </dd>
                <dt className="text-muted-foreground">{t("wifi.columns.security")}</dt>
                <dd>
                  <SecurityBadge network={own} />
                </dd>
              </>
            )}
            {(conn.rxRateMbps ?? conn.txRateMbps) != null && (
              <>
                <dt className="text-muted-foreground">{t("wifi.speed")}</dt>
                <dd>{t("wifi.speedValue", { rx: conn.rxRateMbps ?? "–", tx: conn.txRateMbps ?? "–" })}</dd>
              </>
            )}
          </dl>
        </CardContent>
      )}
    </Card>
  );
}

function AdviceCard({ advice, connected }: { advice: WifiAdvice[]; connected: boolean }) {
  const { t } = useTranslation();
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <Lightbulb className="size-4" />
          {t("wifi.adviceTitle")}
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-3 text-sm" data-testid="wifi-advice">
        {!connected && <p className="text-muted-foreground">{t("wifi.adviceNotConnected")}</p>}
        {connected && advice.length === 0 && <p className="text-muted-foreground">{t("wifi.adviceNone")}</p>}
        {advice.map((a, i) => (
          <div key={`${a.code}-${i}`} className="space-y-1 rounded-lg border p-3">
            <div className="flex flex-wrap items-center gap-2">
              <SeverityBadge severity={a.severity} />
              <span className="font-medium">{t(`wifi.advice.${a.code}.title`)}</span>
              <span className="text-xs text-muted-foreground">
                {t("wifi.confidence", { level: t(`scan.confidence.${a.confidence}`) })}
              </span>
            </div>
            <p className="text-muted-foreground">
              {t(`wifi.advice.${a.code}.text`, {
                ssid: a.ssid ?? t("wifi.hidden"),
                channel: a.channel ?? "?",
                suggested: a.suggestedChannel ?? "?",
                count: a.count ?? 0,
              })}
            </p>
          </div>
        ))}
      </CardContent>
    </Card>
  );
}

const BANDS: WifiBand[] = ["band2", "band5", "band6"];

function ChannelsCard({ channels }: { channels: ChannelUsage[] }) {
  const { t } = useTranslation();
  const bands = BANDS.filter((b) => channels.some((c) => c.band === b));
  if (bands.length === 0) return null;
  const config = { networks: { label: t("wifi.networksOnChannel"), color: "var(--muted-foreground)" } } satisfies ChartConfig;

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">{t("wifi.channelsTitle")}</CardTitle>
        <CardDescription>{t("wifi.channelsHint")}</CardDescription>
      </CardHeader>
      <CardContent>
        <Tabs defaultValue={bands[0]}>
          <TabsList>
            {bands.map((b) => (
              <TabsTrigger key={b} value={b}>
                {BAND_LABEL[b]}
              </TabsTrigger>
            ))}
          </TabsList>
          {bands.map((b) => {
            const data = channels.filter((c) => c.band === b).map((c) => ({ ...c, label: String(c.channel) }));
            return (
              <TabsContent key={b} value={b}>
                <ChartContainer config={config} className="h-56 w-full">
                  <BarChart data={data} margin={{ left: 4, right: 12, top: 8 }}>
                    <CartesianGrid vertical={false} />
                    <XAxis dataKey="label" tickLine={false} axisLine={false} />
                    <YAxis width={32} allowDecimals={false} tickLine={false} axisLine={false} />
                    <ChartTooltip content={<ChartTooltipContent />} />
                    <Bar dataKey="networks" radius={4} isAnimationActive={false}>
                      {data.map((c) => (
                        <Cell key={c.channel} fill={c.own ? "var(--primary)" : "var(--color-networks)"} />
                      ))}
                    </Bar>
                  </BarChart>
                </ChartContainer>
              </TabsContent>
            );
          })}
        </Tabs>
        <p className="mt-2 text-xs text-muted-foreground">{t("wifi.ownChannelLegend")}</p>
      </CardContent>
    </Card>
  );
}

function SecurityBadge({ network }: { network: WifiNetwork }) {
  const { t } = useTranslation();
  return (
    <Badge variant="outline" className={cn(SECURITY_CLASS[network.security])}>
      {t(`wifi.security.${network.security}`)}
      {network.enterprise ? ` · ${t("wifi.enterprise")}` : ""}
    </Badge>
  );
}

function NetworksCard({ networks }: { networks: WifiNetwork[] }) {
  const { t } = useTranslation();
  const [grouped, setGrouped] = useState(true);
  const [sort, setSort] = useState<NetworkSort>("signal");
  const rows = useMemo(() => {
    const list = grouped
      ? groupBySsid(networks).map((g) => ({ network: g.best, accessPoints: g.accessPoints }))
      : networks.map((n) => ({ network: n, accessPoints: 1 }));
    return sortNetworks(
      list.map((r) => ({ ...r, best: r.network })),
      sort,
    );
  }, [networks, grouped, sort]);

  const header = (key: NetworkSort, label: string) => (
    <TableHead>
      <button type="button" className={cn("hover:underline", sort === key && "font-semibold")} onClick={() => setSort(key)}>
        {label}
      </button>
    </TableHead>
  );

  return (
    <Card>
      <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-3">
        <CardTitle className="text-base">{t("wifi.networksTitle", { count: networks.length })}</CardTitle>
        <div className="flex items-center gap-2">
          <Checkbox id="wifi-grouped" checked={grouped} onCheckedChange={(v) => setGrouped(v === true)} />
          <Label htmlFor="wifi-grouped" className="font-normal">
            {t("wifi.groupBySsid")}
          </Label>
        </div>
      </CardHeader>
      <CardContent>
        {networks.length === 0 ? (
          <p className="text-sm text-muted-foreground">{t("wifi.noNetworks")}</p>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                {header("ssid", "SSID")}
                <TableHead>{grouped ? t("wifi.columns.accessPoints") : "BSSID"}</TableHead>
                {header("channel", t("wifi.columns.channel"))}
                {header("signal", t("wifi.columns.signal"))}
                <TableHead>{t("wifi.columns.security")}</TableHead>
                <TableHead>{t("wifi.columns.standard")}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {rows.map(({ network: n, accessPoints }) => (
                <TableRow key={n.bssid} className={cn(n.connected && "bg-primary/5")} data-testid={`wifi-row-${n.bssid}`}>
                  <TableCell className="font-medium">
                    {n.ssid ?? <span className="text-muted-foreground italic">{t("wifi.hidden")}</span>}
                    {n.connected && (
                      <Badge variant="default" className="ml-2">
                        {t("wifi.you")}
                      </Badge>
                    )}
                  </TableCell>
                  <TableCell className="font-mono text-xs">{grouped ? accessPoints : n.bssid}</TableCell>
                  <TableCell>
                    {n.band ? BAND_LABEL[n.band] : "?"} · {n.channel ?? "?"}
                  </TableCell>
                  <TableCell>
                    <div className="flex items-center gap-2">
                      <div className="h-1.5 w-16 overflow-hidden rounded-full bg-muted">
                        <div className="h-full bg-primary" style={{ width: `${n.signalPercent}%` }} />
                      </div>
                      <span className="font-mono text-xs">{n.rssiDbm} dBm</span>
                    </div>
                  </TableCell>
                  <TableCell>
                    <SecurityBadge network={n} />
                    {n.wps && (
                      <Badge variant="outline" className="ml-1">
                        WPS
                      </Badge>
                    )}
                  </TableCell>
                  <TableCell>{n.generation ?? "–"}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </CardContent>
    </Card>
  );
}
