import { useEffect, useRef, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { useVirtualizer } from "@tanstack/react-virtual";
import { ChevronDown, ChevronRight, Loader2 } from "lucide-react";
import { useTranslation } from "react-i18next";

import { ErrorAlert } from "@/components/ErrorAlert";
import { Badge } from "@/components/ui/badge";
import {
  HEX_ROW,
  ancestorIds,
  asciiChar,
  hexByte,
  hexRows,
  nodeAtOffset,
  type ByteRange,
} from "@/features/capture/format";
import { commands, type Field, type PacketDetail } from "@/lib/bindings";
import { useCaptureStore } from "@/lib/capture";
import { cn } from "@/lib/utils";

/** Detail of the selected packet: layer tree and bytes side by side. */
export function PacketDetailPane() {
  const { t } = useTranslation();
  const selected = useCaptureStore((s) => s.selected);
  const generation = useCaptureStore((s) => s.generation);
  const detail = useQuery({
    queryKey: ["capturePacket", generation, selected],
    queryFn: () => commands.capturePacketDetail(selected ?? 0),
    enabled: selected !== null,
    staleTime: Infinity,
  });

  return (
    <div className="flex h-[45%] min-h-[200px] gap-2">
      {selected === null ? (
        <p className="flex-1 rounded-lg border p-4 text-sm text-muted-foreground">{t("capture.detail.select")}</p>
      ) : detail.isLoading ? (
        <p className="flex flex-1 items-center gap-2 rounded-lg border p-4 text-sm text-muted-foreground">
          <Loader2 className="size-4 animate-spin" />
          {t("capture.detail.loading")}
        </p>
      ) : detail.error != null ? (
        <div className="flex-1">
          <ErrorAlert error={detail.error} />
        </div>
      ) : detail.data ? (
        <DetailView key={`${generation}-${detail.data.index}`} detail={detail.data} />
      ) : null}
    </div>
  );
}

function DetailView({ detail }: { detail: PacketDetail }) {
  const { t } = useTranslation();
  const [range, setRange] = useState<ByteRange | null>(null);
  // Layers are collapsed except the innermost one, like a first look.
  const [expanded, setExpanded] = useState<Set<string>>(
    () => new Set([String(detail.dissection.layers.length - 1)]),
  );
  const treeRef = useRef<HTMLDivElement>(null);

  function toggle(id: string) {
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  /** A byte was clicked: select the field that covers it. */
  function pickByte(offset: number) {
    const node = nodeAtOffset(detail.dissection.layers, offset);
    if (!node) return;
    setRange(node);
    setExpanded((prev) => new Set([...prev, ...ancestorIds(node.id)]));
  }

  // Keep the selected tree node visible after a byte was clicked.
  useEffect(() => {
    if (!range) return;
    const el = treeRef.current?.querySelector(`[data-node="${CSS.escape(range.id)}"]`);
    el?.scrollIntoView?.({ block: "nearest" });
  }, [range]);

  return (
    <>
      <div
        ref={treeRef}
        className="min-w-0 flex-1 overflow-auto rounded-lg border p-1 font-mono text-xs"
        role="tree"
        data-testid="packet-tree"
      >
        {detail.dissection.layers.map((layer, i) => {
          const id = String(i);
          const open = expanded.has(id);
          return (
            <div key={id} role="treeitem" aria-expanded={open} aria-selected={range?.id === id}>
              <TreeRow
                id={id}
                depth={0}
                open={open}
                hasChildren={layer.fields.length > 0}
                selected={range?.id === id}
                onToggle={() => toggle(id)}
                onSelect={() => setRange({ id, offset: layer.offset, length: layer.length })}
              >
                <span className="font-medium">{layer.title}</span>
                {layer.malformed && (
                  <Badge variant="destructive" className="ml-2 h-4 px-1 text-[10px]">
                    {t("capture.detail.malformed")}
                  </Badge>
                )}
              </TreeRow>
              {open && (
                <FieldNodes
                  fields={layer.fields}
                  prefix={id}
                  depth={1}
                  expanded={expanded}
                  selectedId={range?.id ?? null}
                  onToggle={toggle}
                  onSelect={setRange}
                />
              )}
            </div>
          );
        })}
      </div>
      <HexView data={detail.data} range={range} onPick={pickByte} />
    </>
  );
}

function FieldNodes({
  fields,
  prefix,
  depth,
  expanded,
  selectedId,
  onToggle,
  onSelect,
}: {
  fields: Field[];
  prefix: string;
  depth: number;
  expanded: Set<string>;
  selectedId: string | null;
  onToggle: (id: string) => void;
  onSelect: (range: ByteRange) => void;
}) {
  const { t } = useTranslation();
  return fields.map((field, i) => {
    const id = `${prefix}/${i}`;
    const open = expanded.has(id);
    // English label from Rust; Czech where a translation exists.
    const label = t(`captureFields.${field.label}` as never, { defaultValue: field.label });
    return (
      <div key={id} role="treeitem" aria-expanded={field.children.length > 0 ? open : undefined}>
        <TreeRow
          id={id}
          depth={depth}
          open={open}
          hasChildren={field.children.length > 0}
          selected={selectedId === id}
          onToggle={() => onToggle(id)}
          onSelect={() => onSelect({ id, offset: field.offset, length: field.length })}
        >
          <span title={field.key}>{label}</span>
          {field.display && <span>: {field.display}</span>}
        </TreeRow>
        {open && field.children.length > 0 && (
          <FieldNodes
            fields={field.children}
            prefix={id}
            depth={depth + 1}
            expanded={expanded}
            selectedId={selectedId}
            onToggle={onToggle}
            onSelect={onSelect}
          />
        )}
      </div>
    );
  });
}

function TreeRow({
  id,
  depth,
  open,
  hasChildren,
  selected,
  onToggle,
  onSelect,
  children,
}: {
  id: string;
  depth: number;
  open: boolean;
  hasChildren: boolean;
  selected: boolean;
  onToggle: () => void;
  onSelect: () => void;
  children: React.ReactNode;
}) {
  const { t } = useTranslation();
  return (
    <div
      data-node={id}
      className={cn(
        "flex cursor-default items-center gap-0.5 rounded px-1 py-px whitespace-nowrap",
        selected ? "bg-primary text-primary-foreground" : "hover:bg-accent",
      )}
      style={{ paddingLeft: depth * 16 + 4 }}
      onClick={onSelect}
      onDoubleClick={hasChildren ? onToggle : undefined}
    >
      {hasChildren ? (
        <button
          type="button"
          className="rounded p-0.5 hover:bg-black/10 dark:hover:bg-white/10"
          aria-label={t(open ? "capture.detail.collapse" : "capture.detail.expand")}
          onClick={(e) => {
            e.stopPropagation();
            onToggle();
          }}
        >
          {open ? <ChevronDown className="size-3.5" /> : <ChevronRight className="size-3.5" />}
        </button>
      ) : (
        <span className="inline-block w-[18px]" />
      )}
      {children}
    </div>
  );
}

const HEX_ROW_HEIGHT = 18;

/** Offset | hex | ASCII; the selected field's bytes are highlighted. */
function HexView({
  data,
  range,
  onPick,
}: {
  data: number[];
  range: ByteRange | null;
  onPick: (offset: number) => void;
}) {
  const { t } = useTranslation();
  const rows = hexRows(data);
  const scrollRef = useRef<HTMLDivElement>(null);
  // The React Compiler skips memoizing this component: the virtualizer
  // returns fresh functions on every scroll, which is what we want.
  // eslint-disable-next-line react-hooks/incompatible-library
  const virtualizer = useVirtualizer({
    count: rows.length,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => HEX_ROW_HEIGHT,
    overscan: 10,
    initialRect: { width: 560, height: 300 },
  });

  useEffect(() => {
    if (range && range.length > 0) {
      virtualizer.scrollToIndex(Math.floor(range.offset / HEX_ROW), { align: "auto" });
    }
  }, [range, virtualizer]);

  const inRange = (offset: number) =>
    range !== null && offset >= range.offset && offset < range.offset + range.length;

  return (
    <div
      ref={scrollRef}
      className="w-[32rem] shrink-0 overflow-auto rounded-lg border p-1 font-mono text-xs"
      aria-label={t("capture.detail.bytes")}
      data-testid="hex-view"
    >
      <div style={{ height: virtualizer.getTotalSize() }} className="relative">
        {virtualizer.getVirtualItems().map((item) => {
          const row = rows[item.index];
          return (
            <div
              key={item.key}
              className="absolute top-0 left-0 flex gap-3 px-1 whitespace-pre"
              style={{ height: item.size, transform: `translateY(${item.start}px)` }}
            >
              <span className="text-muted-foreground">{row.offset.toString(16).padStart(4, "0")}</span>
              <span>
                {row.bytes.map((byte, i) => {
                  const offset = row.offset + i;
                  return (
                    <span
                      key={offset}
                      data-offset={offset}
                      onClick={() => onPick(offset)}
                      className={cn(
                        "cursor-default px-[2px]",
                        i === 8 && "ml-2",
                        inRange(offset) ? "rounded-sm bg-primary/25 text-foreground" : "hover:bg-accent",
                      )}
                    >
                      {hexByte(byte)}
                    </span>
                  );
                })}
              </span>
              <span>
                {row.bytes.map((byte, i) => {
                  const offset = row.offset + i;
                  return (
                    <span
                      key={offset}
                      onClick={() => onPick(offset)}
                      className={cn(inRange(offset) && "rounded-sm bg-primary/25")}
                    >
                      {asciiChar(byte)}
                    </span>
                  );
                })}
              </span>
            </div>
          );
        })}
      </div>
    </div>
  );
}
