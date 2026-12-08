import { useEffect, useRef, type KeyboardEvent } from "react";
import { useVirtualizer } from "@tanstack/react-virtual";
import { useTranslation } from "react-i18next";

import { formatTime, protocolTint } from "@/features/capture/format";
import { indexAt, positionOf, useCaptureStore, visibleCount } from "@/lib/capture";
import { cn } from "@/lib/utils";

const ROW_HEIGHT = 24;
const COLUMNS =
  "grid grid-cols-[4.5rem_6.5rem_minmax(7rem,1fr)_minmax(7rem,1fr)_5.5rem_4rem_minmax(12rem,3fr)] gap-x-2 px-2";

/**
 * The packet list. Only the visible rows are rendered (virtualized), so
 * 100 000 packets scroll smoothly. Follows new packets while recording
 * unless the user scrolled up; ↑ ↓ PageUp PageDown Home End move the
 * selection.
 */
export function PacketList() {
  const { t } = useTranslation();
  const rows = useCaptureStore((s) => s.rows);
  // `rows` is appended in place: subscribe to its length for re-renders.
  useCaptureStore((s) => s.rows.length);
  const filter = useCaptureStore((s) => s.filter);
  const selected = useCaptureStore((s) => s.selected);
  const select = useCaptureStore((s) => s.select);
  const phase = useCaptureStore((s) => s.phase);

  const count = visibleCount(rows, filter);
  const scrollRef = useRef<HTMLDivElement>(null);
  const followNew = useRef(true);
  // The React Compiler skips memoizing this component: the virtualizer
  // returns fresh functions on every scroll, which is what we want.
  // eslint-disable-next-line react-hooks/incompatible-library
  const virtualizer = useVirtualizer({
    count,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => ROW_HEIGHT,
    overscan: 20,
    // Size before the first measurement (and in tests, which have no layout).
    initialRect: { width: 1000, height: 400 },
  });

  useEffect(() => {
    if (phase !== "idle" && followNew.current && count > 0) {
      virtualizer.scrollToIndex(count - 1, { align: "end" });
    }
  }, [count, phase, virtualizer]);

  // A new capture starts at the top and follows again.
  useEffect(() => {
    if (rows.length === 0) followNew.current = true;
  }, [rows.length]);

  function onScroll() {
    const el = scrollRef.current;
    if (!el) return;
    followNew.current = el.scrollHeight - el.scrollTop - el.clientHeight < ROW_HEIGHT * 2;
  }

  function selectPosition(position: number) {
    if (count === 0) return;
    const clamped = Math.max(0, Math.min(count - 1, position));
    const index = indexAt(filter, clamped);
    if (index < 0) return;
    followNew.current = false;
    select(index);
    virtualizer.scrollToIndex(clamped, { align: "auto" });
  }

  function onKeyDown(event: KeyboardEvent<HTMLDivElement>) {
    const current = selected === null ? -1 : positionOf(filter, selected);
    const page = Math.max(1, Math.floor((scrollRef.current?.clientHeight ?? 400) / ROW_HEIGHT) - 1);
    const target: Record<string, number> = {
      ArrowDown: current + 1,
      ArrowUp: current < 0 ? 0 : current - 1,
      PageDown: current + page,
      PageUp: current - page,
      Home: 0,
      End: count - 1,
    };
    if (event.key in target) {
      event.preventDefault();
      selectPosition(target[event.key]);
    }
  }

  return (
    <div className="flex min-h-[160px] flex-1 flex-col overflow-hidden rounded-lg border">
      <div
        className={cn(COLUMNS, "border-b bg-muted/60 py-1 text-xs font-medium text-muted-foreground")}
        role="row"
      >
        <span role="columnheader">{t("capture.columns.number")}</span>
        <span role="columnheader">{t("capture.columns.time")}</span>
        <span role="columnheader">{t("capture.columns.source")}</span>
        <span role="columnheader">{t("capture.columns.destination")}</span>
        <span role="columnheader">{t("capture.columns.protocol")}</span>
        <span role="columnheader" className="text-right">
          {t("capture.columns.length")}
        </span>
        <span role="columnheader">{t("capture.columns.info")}</span>
      </div>
      <div
        ref={scrollRef}
        onScroll={onScroll}
        onKeyDown={onKeyDown}
        tabIndex={0}
        role="grid"
        aria-label={t("capture.listLabel")}
        aria-rowcount={count}
        className="relative min-h-0 flex-1 overflow-auto font-mono text-xs outline-none focus-visible:ring-2 focus-visible:ring-ring/50"
      >
        {count === 0 ? (
          <p className="p-4 font-sans text-sm text-muted-foreground">
            {phase === "recording"
              ? t("capture.list.waiting")
              : filter.text && rows.length > 0
                ? t("capture.list.noMatch")
                : t("capture.list.empty")}
          </p>
        ) : (
          <div style={{ height: virtualizer.getTotalSize() }} className="relative w-full">
            {virtualizer.getVirtualItems().map((item) => {
              const index = indexAt(filter, item.index);
              const row = rows[index];
              const isSelected = index === selected;
              return (
                <div
                  key={item.key}
                  role="row"
                  aria-selected={isSelected}
                  data-index={index}
                  onClick={() => {
                    followNew.current = false;
                    select(index);
                    // Arrow keys continue from here.
                    scrollRef.current?.focus({ preventScroll: true });
                  }}
                  style={{ height: item.size, transform: `translateY(${item.start}px)` }}
                  className={cn(
                    COLUMNS,
                    "absolute top-0 left-0 w-full cursor-default items-center whitespace-nowrap",
                    isSelected ? "bg-primary text-primary-foreground" : row ? protocolTint(row.protocol) : "",
                    !isSelected && "hover:brightness-95 dark:hover:brightness-125",
                  )}
                >
                  {row ? (
                    <>
                      <span role="gridcell">{row.index + 1}</span>
                      <span role="gridcell">{formatTime(row.time)}</span>
                      <span role="gridcell" className="truncate" title={row.source}>
                        {row.source}
                      </span>
                      <span role="gridcell" className="truncate" title={row.destination}>
                        {row.destination}
                      </span>
                      <span role="gridcell" className="truncate">
                        {row.protocol}
                      </span>
                      <span role="gridcell" className="text-right">
                        {row.length}
                      </span>
                      <span role="gridcell" className="truncate" title={row.info}>
                        {row.info}
                      </span>
                    </>
                  ) : (
                    <span role="gridcell">{index + 1}</span>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
