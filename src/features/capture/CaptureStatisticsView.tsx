import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Bar, BarChart, CartesianGrid, XAxis, YAxis } from "recharts";
import { Loader2 } from "lucide-react";
import { useTranslation } from "react-i18next";

import { ErrorAlert } from "@/components/ErrorAlert";
import { NativeSelect } from "@/components/NativeSelect";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { ChartContainer, ChartTooltip, ChartTooltipContent, type ChartConfig } from "@/components/ui/chart";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { formatBytes } from "@/features/capture/format";
import { commands, type Conversation, type ConversationKind, type ProtocolNode } from "@/lib/bindings";
import { useCaptureStore } from "@/lib/capture";

/** Conversations shown per kind (busiest first). */
const MAX_CONVERSATIONS = 200;
const KINDS: ConversationKind[] = ["ip", "tcp", "udp", "ethernet"];

/** Protocol hierarchy, traffic over time and conversations. */
export function CaptureStatisticsView() {
  const { t } = useTranslation();
  const generation = useCaptureStore((s) => s.generation);
  const phase = useCaptureStore((s) => s.phase);
  const hasPackets = useCaptureStore((s) => s.rows.length > 0);
  const stats = useQuery({
    // Fetched again when recording ends.
    queryKey: ["captureStatistics", generation, phase === "idle"],
    queryFn: () => commands.captureStatistics(),
    enabled: hasPackets,
    refetchInterval: phase === "recording" ? 3000 : false,
    staleTime: Infinity,
  });

  if (!hasPackets) {
    return <p className="p-2 text-sm text-muted-foreground">{t("capture.stats.empty")}</p>;
  }
  if (stats.error != null) return <ErrorAlert error={stats.error} />;
  if (!stats.data) {
    return (
      <p className="flex items-center gap-2 p-2 text-sm text-muted-foreground">
        <Loader2 className="size-4 animate-spin" />
        {t("capture.stats.loading")}
      </p>
    );
  }
  const data = stats.data;
  return (
    <div className="space-y-4 pb-2">
      <div className="grid gap-4 xl:grid-cols-2">
        <ProtocolCard root={data.protocols} />
        <IoCard points={data.io.points} interval={data.io.interval ?? 1} />
      </div>
      <ConversationsCard conversations={data.conversations} />
    </div>
  );
}

interface FlatNode {
  node: ProtocolNode;
  depth: number;
  key: string;
}

function flatten(node: ProtocolNode, depth = 0, key = node.protocol): FlatNode[] {
  return [
    { node, depth, key },
    ...node.children.flatMap((c) => flatten(c, depth + 1, `${key}/${c.protocol}`)),
  ];
}

function ProtocolCard({ root }: { root: ProtocolNode }) {
  const { t } = useTranslation();
  const rows = useMemo(() => flatten(root), [root]);
  const total = Math.max(1, root.packets);
  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">{t("capture.stats.protocols")}</CardTitle>
        <CardDescription>{t("capture.stats.protocolsHint")}</CardDescription>
      </CardHeader>
      <CardContent>
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t("capture.stats.protocol")}</TableHead>
              <TableHead className="text-right">{t("capture.stats.packets")}</TableHead>
              <TableHead className="w-32">%</TableHead>
              <TableHead className="text-right">{t("capture.stats.bytes")}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {rows.map(({ node, depth, key }) => {
              const share = (node.packets / total) * 100;
              return (
                <TableRow key={key}>
                  <TableCell className="font-mono text-xs" style={{ paddingLeft: depth * 16 + 8 }}>
                    {node.protocol}
                  </TableCell>
                  <TableCell className="text-right tabular-nums">{node.packets}</TableCell>
                  <TableCell>
                    <div className="flex items-center gap-2">
                      <div className="h-1.5 w-16 overflow-hidden rounded bg-muted">
                        <div className="h-full bg-primary" style={{ width: `${share}%` }} />
                      </div>
                      <span className="text-xs tabular-nums">{share.toFixed(1)}</span>
                    </div>
                  </TableCell>
                  <TableCell className="text-right tabular-nums">{formatBytes(node.bytes)}</TableCell>
                </TableRow>
              );
            })}
          </TableBody>
        </Table>
      </CardContent>
    </Card>
  );
}

function IoCard({ points, interval }: { points: { time: number | null; packets: number }[]; interval: number }) {
  const { t } = useTranslation();
  const config = {
    packets: { label: t("capture.stats.packets"), color: "var(--primary)" },
  } satisfies ChartConfig;
  const data = points.map((p) => ({ time: (p.time ?? 0).toFixed(interval < 1 ? 1 : 0), packets: p.packets }));
  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">{t("capture.stats.io")}</CardTitle>
        <CardDescription>{t("capture.stats.ioHint", { seconds: interval })}</CardDescription>
      </CardHeader>
      <CardContent>
        <ChartContainer config={config} className="h-56 w-full">
          <BarChart data={data} margin={{ left: 4, right: 12, top: 8 }}>
            <CartesianGrid vertical={false} />
            <XAxis dataKey="time" tickLine={false} axisLine={false} minTickGap={24} unit=" s" />
            <YAxis width={40} allowDecimals={false} tickLine={false} axisLine={false} />
            <ChartTooltip content={<ChartTooltipContent />} />
            <Bar dataKey="packets" fill="var(--color-packets)" isAnimationActive={false} />
          </BarChart>
        </ChartContainer>
      </CardContent>
    </Card>
  );
}

function ConversationsCard({ conversations }: { conversations: Conversation[] }) {
  const { t } = useTranslation();
  const [kind, setKind] = useState<ConversationKind>("ip");
  const rows = useMemo(
    () =>
      conversations
        .filter((c) => c.kind === kind)
        .sort((x, y) => (y.bytesAToB ?? 0) + (y.bytesBToA ?? 0) - ((x.bytesAToB ?? 0) + (x.bytesBToA ?? 0)))
        .slice(0, MAX_CONVERSATIONS),
    [conversations, kind],
  );
  return (
    <Card>
      <CardHeader className="flex flex-row items-start justify-between gap-4">
        <div className="space-y-1.5">
          <CardTitle className="text-base">{t("capture.stats.conversations")}</CardTitle>
          <CardDescription>{t("capture.stats.conversationsHint")}</CardDescription>
        </div>
        <NativeSelect
          aria-label={t("capture.stats.kind")}
          className="w-36"
          value={kind}
          onChange={(e) => setKind(e.target.value as ConversationKind)}
        >
          {KINDS.map((k) => (
            <option key={k} value={k}>
              {t(`capture.stats.kinds.${k}`)}
            </option>
          ))}
        </NativeSelect>
      </CardHeader>
      <CardContent>
        {rows.length === 0 ? (
          <p className="text-sm text-muted-foreground">{t("capture.stats.noConversations")}</p>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{t("capture.stats.endpointA")}</TableHead>
                <TableHead>{t("capture.stats.endpointB")}</TableHead>
                <TableHead className="text-right">{t("capture.stats.aToB")}</TableHead>
                <TableHead className="text-right">{t("capture.stats.bToA")}</TableHead>
                <TableHead className="text-right">{t("capture.stats.bytes")}</TableHead>
                <TableHead className="text-right">{t("capture.stats.start")}</TableHead>
                <TableHead className="text-right">{t("capture.stats.duration")}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {rows.map((c) => (
                <TableRow key={`${c.a}-${c.b}`}>
                  <TableCell className="font-mono text-xs">{c.a}</TableCell>
                  <TableCell className="font-mono text-xs">{c.b}</TableCell>
                  <TableCell className="text-right tabular-nums">{c.packetsAToB}</TableCell>
                  <TableCell className="text-right tabular-nums">{c.packetsBToA}</TableCell>
                  <TableCell className="text-right tabular-nums">
                    {formatBytes((c.bytesAToB ?? 0) + (c.bytesBToA ?? 0))}
                  </TableCell>
                  <TableCell className="text-right tabular-nums">{(c.start ?? 0).toFixed(3)} s</TableCell>
                  <TableCell className="text-right tabular-nums">{(c.duration ?? 0).toFixed(3)} s</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </CardContent>
    </Card>
  );
}
