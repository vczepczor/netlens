import type {
  CaptureEvent,
  CaptureInfo,
  CaptureInterface,
  CaptureState,
  CaptureStats,
  Field,
  Layer,
  PacketDetail,
  PacketSummary,
} from "@/lib/bindings";

/** Hand-made capture data for tests of the Capture screen. */
export function summary(index: number, over: Partial<PacketSummary> = {}): PacketSummary {
  return {
    index,
    time: index * 0.5,
    length: 60,
    captured: 60,
    source: "192.168.1.20",
    destination: "192.168.1.1",
    protocol: "UDP",
    info: `packet ${index}`,
    ...over,
  };
}

export function summaries(count: number, from = 0): PacketSummary[] {
  return Array.from({ length: count }, (_, i) => summary(from + i));
}

export function stats(packets: number, over: Partial<CaptureStats> = {}): CaptureStats {
  return { packets, bytes: packets * 60, storedBytes: packets * 60, dropped: 0, ifDropped: 0, elapsed: 1, ...over };
}

export function info(packets: number, over: Partial<CaptureInfo> = {}): CaptureInfo {
  return {
    origin: { kind: "file", name: "sample.pcapng" },
    linkType: 1,
    linkName: "Ethernet",
    snaplen: 65535,
    packets,
    bytes: packets * 60,
    recording: false,
    stopReason: "endOfInput",
    notes: { skipped: 0, truncated: false },
    ...over,
  };
}

export function captureState(over: Partial<CaptureState> = {}): CaptureState {
  return { noticeAccepted: true, info: null, opId: null, ...over };
}

export const STARTED: CaptureEvent = { type: "started", linkType: 1, startedMs: 0 };

export function packets(count: number, from = 0): CaptureEvent {
  return { type: "packets", packets: summaries(count, from), stats: stats(from + count) };
}

export function finished(count: number): CaptureEvent {
  return { type: "finished", reason: "endOfInput", stats: stats(count) };
}

export const INTERFACES: CaptureInterface[] = [
  { device: "eth1", label: "Ethernet", description: "", ipv4: [], kind: "adapter", isDefault: false, monitor: false },
  {
    device: "wlan0",
    label: "Wi-Fi",
    description: "",
    ipv4: ["192.168.1.20"],
    kind: "adapter",
    isDefault: true,
    monitor: false,
  },
  { device: "wlan1", label: "USB Wi-Fi", description: "", ipv4: [], kind: "adapter", isDefault: false, monitor: true },
];

function field(key: string, label: string, display: string, offset: number, length: number, children: Field[] = []) {
  return { key, label, display, offset, length, children };
}

/** Ethernet (0–13) around IPv4 (14–33); the flags byte is a nested field. */
export const LAYERS: Layer[] = [
  {
    protocol: "eth",
    title: "Ethernet II",
    offset: 0,
    length: 14,
    malformed: false,
    fields: [
      field("eth.dst", "Destination", "ff:ff:ff:ff:ff:ff", 0, 6),
      field("eth.src", "Source", "02:00:00:00:00:01", 6, 6),
    ],
  },
  {
    protocol: "ip",
    title: "Internet Protocol Version 4",
    offset: 14,
    length: 20,
    malformed: true,
    fields: [
      field("ip.ttl", "Time to live", "64", 22, 1),
      field("ip.flags", "Flags", "0x40", 20, 2, [field("ip.flags.df", "Don't fragment", "Set", 20, 1)]),
    ],
  },
];

export function detail(index: number): PacketDetail {
  return {
    index,
    timestampMs: 0,
    time: 0,
    dissection: { layers: LAYERS } as PacketDetail["dissection"],
    data: Array.from({ length: 34 }, (_, i) => 0x30 + i),
  };
}
