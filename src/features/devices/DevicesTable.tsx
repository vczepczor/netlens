import { Fragment, useMemo, useState } from "react";
import {
  createColumnHelper,
  createSortedRowModel,
  rowSortingFeature,
  sortFn_alphanumeric,
  sortFn_basic,
  tableFeatures,
  useTable,
  type SortingState,
} from "@tanstack/react-table";
import { ArrowDown, ArrowUp, ChevronRight, Monitor } from "lucide-react";
import { useTranslation } from "react-i18next";

import { Badge } from "@/components/ui/badge";
import { DeviceOpenPorts } from "@/features/devices/DeviceOpenPorts";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import type { DiscoverySource, Host } from "@/lib/bindings";
import { formatMs } from "@/lib/diag";
import { ipSortKey } from "@/lib/discovery";
import { cn } from "@/lib/utils";

const features = tableFeatures({
  rowSortingFeature,
  sortedRowModel: createSortedRowModel(),
  sortFns: { alphanumeric: sortFn_alphanumeric, basic: sortFn_basic },
});

const column = createColumnHelper<typeof features, Host>();

function formatDate(ms: number | null, locale: string) {
  return ms == null ? "—" : new Date(ms).toLocaleString(locale);
}

/** Long names/vendors are cut to keep the table narrow; full text on hover. */
function Truncated({ text }: { text: string }) {
  if (!text) return <span className="text-muted-foreground">—</span>;
  return (
    <span className="block max-w-48 truncate" title={text}>
      {text}
    </span>
  );
}

function SourceBadges({ sources }: { sources: DiscoverySource[] }) {
  const { t } = useTranslation();
  return (
    <div className="flex max-w-56 flex-wrap gap-1">
      {sources.map((s) => (
        <Badge key={s} variant={s === "local" ? "default" : "outline"} className="font-normal">
          {t(`devices.source.${s}`)}
        </Badge>
      ))}
    </div>
  );
}

function HostDetail({ host }: { host: Host }) {
  const { t, i18n } = useTranslation();
  return (
    <div className="grid gap-4 p-3 text-sm sm:grid-cols-3" data-testid={`detail-${host.ip}`}>
      <div>
        <p className="mb-1 font-medium">{t("devices.detail.names")}</p>
        {host.names.length === 0 ? (
          <p className="text-muted-foreground">{t("devices.detail.none")}</p>
        ) : (
          <ul className="space-y-0.5">
            {host.names.map((n) => (
              <li key={`${n.source}-${n.name}`}>
                {n.name} <span className="text-xs text-muted-foreground">({t(`devices.source.${n.source}`)})</span>
              </li>
            ))}
          </ul>
        )}
      </div>
      <div className="sm:col-span-2">
        <p className="mb-1 font-medium">{t("devices.detail.services")}</p>
        {host.services.length === 0 ? (
          <p className="text-muted-foreground">{t("devices.detail.none")}</p>
        ) : (
          <ul className="max-h-40 space-y-0.5 overflow-y-auto font-mono text-xs">
            {host.services.map((s) => (
              <li key={`${s.source}-${s.name}`} className="break-all">
                <span className="text-muted-foreground">{t(`devices.source.${s.source}`)}</span> {s.name}
                {s.detail && <span className="text-muted-foreground"> — {s.detail}</span>}
              </li>
            ))}
          </ul>
        )}
      </div>
      <div className="sm:col-span-3">
        <DeviceOpenPorts ip={host.ip} />
      </div>
      <div className="text-xs text-muted-foreground sm:col-span-3">
        {t("devices.detail.firstSeen")}: {formatDate(host.firstSeenMs, i18n.language)} ·{" "}
        {t("devices.detail.lastSeen")}: {formatDate(host.lastSeenMs, i18n.language)}
      </div>
    </div>
  );
}

export function DevicesTable({ hosts }: { hosts: Host[] }) {
  const { t, i18n } = useTranslation();
  const [sorting, setSorting] = useState<SortingState>([{ id: "ip", desc: false }]);
  const [expanded, setExpanded] = useState<string | null>(null);

  const columns = useMemo(
    () =>
      column.columns([
        column.accessor((h) => ipSortKey(h.ip), {
          id: "ip",
          header: t("devices.columns.ip"),
          sortFn: "basic",
          cell: ({ row }) => (
            <span className="flex items-center gap-1 font-mono">
              <ChevronRight
                className={cn("size-3.5 text-muted-foreground transition-transform", expanded === row.original.ip && "rotate-90")}
              />
              {row.original.ip}
              {row.original.sources.includes("local") && (
                <Monitor className="size-3.5 text-primary" aria-label={t("devices.thisDevice")} />
              )}
            </span>
          ),
        }),
        column.accessor((h) => h.displayName ?? "", {
          id: "name",
          header: t("devices.columns.name"),
          sortFn: "alphanumeric",
          cell: ({ getValue }) => <Truncated text={getValue()} />,
        }),
        column.accessor((h) => h.vendor ?? "", {
          id: "vendor",
          header: t("devices.columns.vendor"),
          sortFn: "alphanumeric",
          cell: ({ getValue }) => <Truncated text={getValue()} />,
        }),
        column.accessor((h) => h.mac ?? "", {
          id: "mac",
          header: t("devices.columns.mac"),
          sortFn: "alphanumeric",
          cell: ({ row }) =>
            row.original.mac ? (
              <span className="flex items-center gap-1 font-mono text-xs">
                {row.original.mac}
                {row.original.randomMac && (
                  <Badge variant="secondary" title={t("devices.randomMacHint")}>
                    {t("devices.randomMac")}
                  </Badge>
                )}
              </span>
            ) : (
              <span className="text-muted-foreground">—</span>
            ),
        }),
        column.accessor((h) => h.sources.length, {
          id: "sources",
          header: t("devices.columns.sources"),
          sortFn: "basic",
          cell: ({ row }) => <SourceBadges sources={row.original.sources} />,
        }),
        column.accessor((h) => h.latencyMs ?? Number.MAX_SAFE_INTEGER, {
          id: "latency",
          header: t("devices.columns.latency"),
          sortFn: "basic",
          cell: ({ row }) =>
            row.original.latencyMs == null ? (
              <span className="text-muted-foreground">—</span>
            ) : (
              <span className="font-mono text-xs">{formatMs(row.original.latencyMs)} ms</span>
            ),
        }),
        column.accessor((h) => h.lastSeenMs ?? 0, {
          id: "lastSeen",
          header: t("devices.columns.lastSeen"),
          sortFn: "basic",
          cell: ({ row }) => (
            <span className="text-xs text-muted-foreground">{formatDate(row.original.lastSeenMs, i18n.language)}</span>
          ),
        }),
      ]),
    [t, i18n.language, expanded],
  );

  const table = useTable({
    features,
    columns,
    data: hosts,
    state: { sorting },
    onSortingChange: setSorting,
    getRowId: (h) => h.ip,
  });

  return (
    <Table>
      <TableHeader>
        {table.getHeaderGroups().map((group) => (
          <TableRow key={group.id}>
            {group.headers.map((header) => (
              <TableHead key={header.id}>
                <button
                  type="button"
                  className="flex items-center gap-1 font-medium"
                  onClick={header.column.getToggleSortingHandler()}
                >
                  <table.FlexRender header={header} />
                  {header.column.getIsSorted() === "asc" && <ArrowUp className="size-3" />}
                  {header.column.getIsSorted() === "desc" && <ArrowDown className="size-3" />}
                </button>
              </TableHead>
            ))}
          </TableRow>
        ))}
      </TableHeader>
      <TableBody>
        {table.getRowModel().rows.map((row) => (
          <Fragment key={row.id}>
            <TableRow
              className="cursor-pointer"
              aria-expanded={expanded === row.original.ip}
              onClick={() => setExpanded((cur) => (cur === row.original.ip ? null : row.original.ip))}
            >
              {row.getAllCells().map((cell) => (
                <TableCell key={cell.id}>
                  <table.FlexRender cell={cell} />
                </TableCell>
              ))}
            </TableRow>
            {expanded === row.original.ip && (
              <TableRow className="bg-muted/30 hover:bg-muted/30">
                <TableCell colSpan={columns.length}>
                  <HostDetail host={row.original} />
                </TableCell>
              </TableRow>
            )}
          </Fragment>
        ))}
      </TableBody>
    </Table>
  );
}
