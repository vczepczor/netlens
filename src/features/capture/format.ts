import type { Field, Layer } from "@/lib/bindings";

/** Row tint per protocol (packet list), readable in light and dark mode. */
const PROTOCOL_TINTS: [prefix: string, className: string][] = [
  ["TLS", "bg-indigo-50 dark:bg-indigo-950/40"],
  ["QUIC", "bg-indigo-50 dark:bg-indigo-950/40"],
  ["HTTP", "bg-emerald-50 dark:bg-emerald-950/40"],
  ["SSDP", "bg-emerald-50 dark:bg-emerald-950/40"],
  ["DNS", "bg-cyan-50 dark:bg-cyan-950/40"],
  ["MDNS", "bg-cyan-50 dark:bg-cyan-950/40"],
  ["LLMNR", "bg-cyan-50 dark:bg-cyan-950/40"],
  ["NBNS", "bg-cyan-50 dark:bg-cyan-950/40"],
  ["DHCP", "bg-teal-50 dark:bg-teal-950/40"],
  ["ARP", "bg-amber-50 dark:bg-amber-950/40"],
  ["RARP", "bg-amber-50 dark:bg-amber-950/40"],
  ["ICMP", "bg-pink-50 dark:bg-pink-950/40"],
  ["TCP", "bg-violet-50 dark:bg-violet-950/30"],
  ["UDP", "bg-sky-50 dark:bg-sky-950/30"],
];

export function protocolTint(protocol: string): string {
  const upper = protocol.toUpperCase();
  if (upper.includes("MALFORMED")) return "bg-red-50 dark:bg-red-950/40";
  return PROTOCOL_TINTS.find(([prefix]) => upper.startsWith(prefix))?.[1] ?? "";
}

/** `1 234 567 B` → human units (decimal, like network tools). */
export function formatBytes(bytes: number | null): string {
  const value = bytes ?? 0;
  if (value < 1000) return `${value} B`;
  const units = ["kB", "MB", "GB"];
  let scaled = value;
  let unit = -1;
  while (scaled >= 1000 && unit < units.length - 1) {
    scaled /= 1000;
    unit++;
  }
  return `${scaled.toFixed(scaled < 10 ? 2 : 1)} ${units[unit]}`;
}

/** Seconds since the first packet, Wireshark-style (`12.345678`). */
export function formatTime(seconds: number | null): string {
  return (seconds ?? 0).toFixed(6);
}

/** Elapsed recording time as `m:ss`. */
export function formatElapsed(seconds: number | null): string {
  const total = Math.floor(seconds ?? 0);
  const m = Math.floor(total / 60);
  const s = total % 60;
  return `${m}:${s.toString().padStart(2, "0")}`;
}

export const HEX_ROW = 16;

export interface HexRow {
  offset: number;
  bytes: number[];
}

export function hexRows(data: number[]): HexRow[] {
  const rows: HexRow[] = [];
  for (let offset = 0; offset < data.length; offset += HEX_ROW) {
    rows.push({ offset, bytes: data.slice(offset, offset + HEX_ROW) });
  }
  return rows;
}

export function hexByte(byte: number): string {
  return byte.toString(16).padStart(2, "0");
}

/** Printable ASCII or a dot, like every hex viewer. */
export function asciiChar(byte: number): string {
  return byte >= 0x20 && byte < 0x7f ? String.fromCharCode(byte) : ".";
}

/** A selected node of the detail tree: its id and byte range. */
export interface ByteRange {
  /** `layerIndex` or `layerIndex/fieldIndex/childIndex…`. */
  id: string;
  offset: number;
  length: number;
}

/**
 * The most specific node covering byte `offset`: the deepest field with a
 * range around it, else the innermost layer. Used when a byte is clicked.
 */
export function nodeAtOffset(layers: Layer[], offset: number): ByteRange | null {
  let best: ByteRange | null = null;
  const covers = (o: number, l: number) => l > 0 && offset >= o && offset < o + l;
  const better = (l: number) => !best || l <= best.length;

  function walk(fields: Field[], prefix: string) {
    fields.forEach((field, i) => {
      const id = `${prefix}/${i}`;
      if (covers(field.offset, field.length) && better(field.length)) {
        best = { id, offset: field.offset, length: field.length };
      }
      walk(field.children, id);
    });
  }

  layers.forEach((layer, i) => {
    if (covers(layer.offset, layer.length) && better(layer.length)) {
      best = { id: String(i), offset: layer.offset, length: layer.length };
    }
    walk(layer.fields, String(i));
  });
  return best;
}

/** Ids of all ancestors of a node id (to expand the tree down to it). */
export function ancestorIds(id: string): string[] {
  const parts = id.split("/");
  return parts.slice(0, -1).map((_, i) => parts.slice(0, i + 1).join("/"));
}
