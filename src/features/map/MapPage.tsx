import "@xyflow/react/dist/style.css";

import { useMemo, useState } from "react";
import { Background, Controls, ReactFlow, type Edge, type NodeTypes } from "@xyflow/react";
import { Info, Radar, ScanSearch, ShieldAlert } from "lucide-react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router";

import { useUiStore } from "@/app/ui-store";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Label } from "@/components/ui/label";
import { DeviceNode, type DeviceFlowNode } from "@/features/map/DeviceNode";
import { buildMap, type MapNodeData } from "@/features/map/model";
import { KIND_ICON, RISK_STYLE } from "@/features/map/style";
import type { Host, HostRisk, RiskLevel } from "@/lib/bindings";
import { useInterfaces } from "@/lib/diag";
import { useLastDiscovery } from "@/lib/discovery";
import { useHostOsGuess, useLastPortScan } from "@/lib/portscan";
import { useSecuritySummary } from "@/lib/security";
import { cn } from "@/lib/utils";

// Defined once: React Flow re-mounts every node when this object changes.
const NODE_TYPES: NodeTypes = { device: DeviceNode };
const RISK_LEVELS: RiskLevel[] = ["none", "low", "medium", "high", "critical"];

/** Logical map of the local network: gateway in the middle, devices around it. */
export function MapPage() {
  const { t } = useTranslation();
  const discovery = useLastDiscovery();
  const interfaces = useInterfaces();
  const summary = useSecuritySummary();
  const ports = useLastPortScan();
  const [riskyOnly, setRiskyOnly] = useState(false);
  const [selected, setSelected] = useState<string | null>(null);
  const theme = useUiStore((s) => s.resolvedTheme);

  const hosts = useMemo(() => discovery.data?.hosts ?? [], [discovery.data]);
  const risks = useMemo(() => summary.data?.hosts ?? [], [summary.data]);
  const { nodes, edges } = useMemo(
    () =>
      buildMap({
        hosts,
        interfaces: interfaces.data ?? [],
        risks,
        services: ports.data?.services ?? [],
        riskyOnly,
      }),
    [hosts, interfaces.data, risks, ports.data, riskyOnly],
  );
  const selectedNode = nodes.find((n) => n.id === selected && n.data.ip !== "");

  return (
    <div className="space-y-4">
      <header className="space-y-1">
        <h1 className="text-2xl font-semibold tracking-tight">{t("map.title")}</h1>
        <p className="text-muted-foreground">{t("map.subtitle")}</p>
      </header>

      {discovery.isSuccess && hosts.length === 0 ? (
        <Card>
          <CardContent className="flex flex-wrap items-center gap-3 py-6">
            <Radar className="size-5 text-muted-foreground" />
            <span>{t("map.empty")}</span>
            <Button asChild size="sm">
              <Link to="/devices">{t("map.goDevices")}</Link>
            </Button>
          </CardContent>
        </Card>
      ) : (
        <>
          <div className="flex flex-wrap items-center gap-x-6 gap-y-2 text-sm">
            <div className="flex items-center gap-2">
              <Checkbox id="map-risky" checked={riskyOnly} onCheckedChange={(v) => setRiskyOnly(v === true)} />
              <Label htmlFor="map-risky" className="font-normal">
                {t("map.riskyOnly")}
              </Label>
            </div>
            <div className="flex flex-wrap items-center gap-2" aria-label={t("map.legend")}>
              {RISK_LEVELS.map((level) => (
                <span key={level} className={cn("rounded border-2 px-1.5 py-0.5 text-xs", RISK_STYLE[level])}>
                  {t(`findings.riskLevel.${level}`)}
                </span>
              ))}
            </div>
          </div>
          <div className="grid gap-4 lg:grid-cols-[1fr_320px]">
            <div className="h-[calc(100vh-15rem)] min-h-[420px] overflow-hidden rounded-xl border bg-background">
              <ReactFlow<DeviceFlowNode, Edge>
                nodes={nodes}
                edges={edges}
                nodeTypes={NODE_TYPES}
                nodesConnectable={false}
                // React Flow follows the OS theme by default; follow the app's instead.
                forceColorMode={theme}
                fitView
                minZoom={0.2}
                onNodeClick={(_, node) => setSelected(node.id)}
                onPaneClick={() => setSelected(null)}
              >
                <Background />
                <Controls showInteractive={false} />
              </ReactFlow>
            </div>
            {selectedNode ? (
              <DevicePanel
                data={selectedNode.data}
                host={hosts.find((h) => h.ip === selectedNode.data.ip)}
                risk={risks.find((r) => r.ip === selectedNode.data.ip)}
              />
            ) : (
              <Card className="h-fit">
                <CardContent className="py-6 text-sm text-muted-foreground">{t("map.selectHint")}</CardContent>
              </Card>
            )}
          </div>
          <p className="flex items-center gap-2 text-xs text-muted-foreground">
            <Info className="size-3.5 shrink-0" />
            {t("map.logicalNote")}
          </p>
        </>
      )}
    </div>
  );
}

/** Details of the selected device with shortcuts to the other screens. */
function DevicePanel({ data, host, risk }: { data: MapNodeData; host?: Host; risk?: HostRisk }) {
  const { t } = useTranslation();
  const os = useHostOsGuess(data.ip).data;
  const Icon = KIND_ICON[data.kind];
  const openFindings = risk ? risk.counts.critical + risk.counts.high + risk.counts.medium + risk.counts.low + risk.counts.info : 0;

  return (
    <Card className="h-fit" data-testid="map-panel">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <Icon className="size-5" />
          <span className="truncate">{data.label}</span>
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-3 text-sm">
        <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1">
          <dt className="text-muted-foreground">IP</dt>
          <dd className="font-mono">{data.ip}</dd>
          {host?.mac && (
            <>
              <dt className="text-muted-foreground">MAC</dt>
              <dd className="font-mono">{host.mac}</dd>
            </>
          )}
          {data.vendor && (
            <>
              <dt className="text-muted-foreground">{t("map.vendor")}</dt>
              <dd>{data.vendor}</dd>
            </>
          )}
          <dt className="text-muted-foreground">{t("map.kindLabel")}</dt>
          <dd>{t(`map.kind.${data.kind}`)}</dd>
          {os && (
            <>
              <dt className="text-muted-foreground">{t("devices.detail.os.label")}</dt>
              <dd>
                {t(`devices.detail.os.family.${os.family}`)}{" "}
                <span className="text-xs text-muted-foreground">({t("devices.detail.os.lowConfidence")})</span>
              </dd>
            </>
          )}
          <dt className="text-muted-foreground">{t("map.risk")}</dt>
          <dd>{t(`findings.riskLevel.${data.risk}`)}</dd>
        </dl>
        <div className="flex flex-wrap items-center gap-1">
          <span className="text-muted-foreground">{t("map.openPorts")}:</span>
          {data.openPorts.length > 0 ? (
            data.openPorts.map((p) => (
              <Badge key={p} variant="outline">
                {p}
              </Badge>
            ))
          ) : (
            <span className="text-muted-foreground">{t("map.noPorts")}</span>
          )}
        </div>
        <div className="flex flex-col gap-2">
          <Button asChild size="sm" variant="outline">
            <Link to={`/scan?target=${encodeURIComponent(data.ip)}`}>
              <ScanSearch /> {t("map.scanPorts")}
            </Link>
          </Button>
          {openFindings > 0 && (
            <Button asChild size="sm" variant="outline">
              <Link to={`/findings?host=${encodeURIComponent(data.ip)}`}>
                <ShieldAlert /> {t("map.showFindings", { count: openFindings })}
              </Link>
            </Button>
          )}
        </div>
      </CardContent>
    </Card>
  );
}
