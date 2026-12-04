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
import { ArrowDown, ArrowUp, ChevronRight, Flame } from "lucide-react";
import { useTranslation } from "react-i18next";

import { Badge } from "@/components/ui/badge";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { FindingDetail } from "@/features/findings/FindingDetail";
import { SeverityBadge } from "@/features/findings/SeverityBadge";
import type { Finding, SecurityRule } from "@/lib/bindings";
import { ipSortKey } from "@/lib/discovery";
import { localized, severityRank } from "@/lib/security";
import { cn } from "@/lib/utils";

const features = tableFeatures({
  rowSortingFeature,
  sortedRowModel: createSortedRowModel(),
  sortFns: { alphanumeric: sortFn_alphanumeric, basic: sortFn_basic },
});

const column = createColumnHelper<typeof features, Finding>();

const CONFIDENCE_RANK = { low: 1, medium: 2, high: 3 } as const;

function rowId(f: Finding): string {
  return f.id != null ? String(f.id) : `${f.ruleId}-${f.hostIp}-${f.port ?? ""}`;
}

interface Props {
  findings: Finding[];
  rules: Map<string, SecurityRule> | undefined;
  /** Device names by IP (from the last discovery). */
  names: Map<string, string | null>;
}

export function FindingsTable({ findings, rules, names }: Props) {
  const { t, i18n } = useTranslation();
  const [sorting, setSorting] = useState<SortingState>([{ id: "severity", desc: true }]);
  const [expanded, setExpanded] = useState<string | null>(null);

  const lang = i18n.language;

  const columns = useMemo(
    () =>
      column.columns([
        column.accessor((f) => severityRank(f.severity) * 10 + (f.kev ? 1 : 0), {
          id: "severity",
          header: t("findings.columns.severity"),
          sortFn: "basic",
          cell: ({ row }) => (
            <span className="flex items-center gap-1">
              <ChevronRight
                className={cn(
                  "size-3.5 text-muted-foreground transition-transform",
                  expanded === rowId(row.original) && "rotate-90",
                )}
              />
              <SeverityBadge severity={row.original.severity} />
              {row.original.kev && (
                <Flame className="size-3.5 text-destructive" aria-label={t("findings.detail.kev")} />
              )}
            </span>
          ),
        }),
        column.accessor(
          (f) => {
            const rule = rules?.get(f.ruleId);
            return rule ? localized(rule.title, lang) : f.ruleId;
          },
          {
          id: "title",
          header: t("findings.columns.title"),
          sortFn: "alphanumeric",
            cell: ({ getValue }) => <span className="font-medium">{getValue()}</span>,
          },
        ),
        column.accessor((f) => ipSortKey(f.hostIp), {
          id: "device",
          header: t("findings.columns.device"),
          sortFn: "basic",
          cell: ({ row }) => {
            const name = names.get(row.original.hostIp);
            return (
              <span className="flex flex-col">
                <span className="font-mono text-xs">{row.original.hostIp}</span>
                {name && <span className="max-w-40 truncate text-xs text-muted-foreground">{name}</span>}
              </span>
            );
          },
        }),
        column.accessor((f) => f.port ?? 0, {
          id: "port",
          header: t("findings.columns.port"),
          sortFn: "basic",
          cell: ({ row }) => <span className="font-mono text-xs">{row.original.port ?? "—"}</span>,
        }),
        column.accessor((f) => CONFIDENCE_RANK[f.confidence], {
          id: "confidence",
          header: t("findings.columns.confidence"),
          sortFn: "basic",
          cell: ({ row }) => (
            <span className="text-xs" title={t(`findings.detail.confidenceHint.${row.original.confidence}`)}>
              {t(`scan.confidence.${row.original.confidence}`)}
            </span>
          ),
        }),
        column.accessor((f) => f.status, {
          id: "status",
          header: t("findings.columns.status"),
          sortFn: "alphanumeric",
          cell: ({ row }) => (
            <Badge variant={row.original.status === "new" ? "default" : "secondary"} className="font-normal">
              {t(`findings.status.${row.original.status}`)}
            </Badge>
          ),
        }),
      ]),
    [t, lang, rules, names, expanded],
  );

  const table = useTable({
    features,
    columns,
    data: findings,
    state: { sorting },
    onSortingChange: setSorting,
    getRowId: rowId,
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
        {table.getRowModel().rows.map((row) => {
          const id = rowId(row.original);
          return (
            <Fragment key={row.id}>
              <TableRow
                className={cn("cursor-pointer", row.original.status === "resolved" && "opacity-60")}
                aria-expanded={expanded === id}
                onClick={() => setExpanded((cur) => (cur === id ? null : id))}
              >
                {row.getAllCells().map((cell) => (
                  <TableCell key={cell.id}>
                    <table.FlexRender cell={cell} />
                  </TableCell>
                ))}
              </TableRow>
              {expanded === id && (
                <TableRow className="bg-muted/30 hover:bg-muted/30">
                  <TableCell colSpan={columns.length} className="whitespace-normal">
                    <FindingDetail finding={row.original} rule={rules?.get(row.original.ruleId)} />
                  </TableCell>
                </TableRow>
              )}
            </Fragment>
          );
        })}
      </TableBody>
    </Table>
  );
}
