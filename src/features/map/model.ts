import type { Host, HostRisk, NetInterface, PortService, RiskLevel } from "@/lib/bindings";

/** What a device probably is – only for the icon, never a security claim. */
export type DeviceKind = "router" | "printer" | "media" | "mobile" | "nas" | "computer" | "iot" | "unknown";

const PRINTER_PORTS = [515, 631, 9100];
const COMPUTER_PORTS = [22, 135, 139, 445, 3389, 5900];
const PRINTER_VENDOR = /brother|canon|epson|hewlett|\bhp\b|kyocera|lexmark|xerox|ricoh|konica/i;
const NAS_VENDOR = /synology|qnap|western digital|asustor|buffalo/i;
const MEDIA_VENDOR = /roku|sonos|lg electronics|samsung electronics|sony|vizio|tcl|amazon/i;
const IOT_VENDOR = /espressif|tuya|shelly|sonoff|itead|raspberry|nest labs|philips lighting|signify|ring|wyze/i;
const ROUTER_VENDOR = /tp-link|netgear|ubiquiti|mikrotik|zyxel|avm|cisco|juniper|d-link|linksys|tenda/i;

function hasService(host: Host, pattern: RegExp) {
  return host.services.some((s) => pattern.test(s.name) || (s.detail != null && pattern.test(s.detail)));
}

/**
 * Guess the device type from discovery data and open ports. Order matters:
 * the most specific signals (gateway, printer protocols) win.
 */
export function classifyDevice(host: Host, openPorts: number[], isGateway: boolean): DeviceKind {
  const vendor = host.vendor ?? "";
  if (isGateway || hasService(host, /InternetGatewayDevice/i)) return "router";
  if (openPorts.some((p) => PRINTER_PORTS.includes(p)) || hasService(host, /_ipp|_printer|_pdl-datastream/i) || PRINTER_VENDOR.test(vendor)) {
    return "printer";
  }
  if (NAS_VENDOR.test(vendor)) return "nas";
  if (hasService(host, /_googlecast|_airplay|_raop|MediaRenderer|_spotify-connect/i) || MEDIA_VENDOR.test(vendor)) {
    return "media";
  }
  if (IOT_VENDOR.test(vendor) || hasService(host, /_hap\._tcp|_homekit/i)) return "iot";
  if (openPorts.some((p) => COMPUTER_PORTS.includes(p)) || hasService(host, /_workstation|_smb|_rdp|_ssh/i)) {
    return "computer";
  }
  // Phones and tablets use private (randomized) MAC addresses by default.
  if (host.randomMac) return "mobile";
  if (ROUTER_VENDOR.test(vendor)) return "router";
  return "unknown";
}

export interface MapNodeData extends Record<string, unknown> {
  ip: string;
  label: string;
  kind: DeviceKind;
  risk: RiskLevel;
  isSelf: boolean;
  isGateway: boolean;
  vendor: string | null;
  openPorts: number[];
}

export interface MapNode {
  id: string;
  type: "device";
  position: { x: number; y: number };
  data: MapNodeData;
}

export interface MapEdge {
  id: string;
  source: string;
  target: string;
  type: "straight";
}

export interface MapInput {
  hosts: Host[];
  interfaces: NetInterface[];
  risks: HostRisk[];
  services: PortService[];
  /** Show only devices with open findings (plus the gateway and this computer). */
  riskyOnly: boolean;
}

/** Id of the center node when no gateway is known. */
export const NETWORK_NODE_ID = "network";

/** First ring radius and the distance between rings. */
const RING_RADIUS = 260;
const RING_STEP = 170;
/** Minimal arc length between neighbours on a ring. */
const NODE_SPACING = 150;

function ipValue(ip: string) {
  return ip.split(".").reduce((acc, part) => acc * 256 + (Number.parseInt(part, 10) || 0), 0);
}

/** Positions on concentric rings around (0, 0); outer rings hold more nodes. */
export function ringPositions(count: number): { x: number; y: number }[] {
  const out: { x: number; y: number }[] = [];
  let ring = 0;
  while (out.length < count) {
    const radius = RING_RADIUS + ring * RING_STEP;
    const capacity = Math.max(6, Math.floor((2 * Math.PI * radius) / NODE_SPACING));
    const onRing = Math.min(capacity, count - out.length);
    for (let i = 0; i < onRing; i++) {
      // Start at the top and go clockwise; offset odd rings for readability.
      const angle = -Math.PI / 2 + (2 * Math.PI * (i + (ring % 2) * 0.5)) / onRing;
      out.push({ x: Math.round(radius * Math.cos(angle)), y: Math.round(radius * Math.sin(angle)) });
    }
    ring++;
  }
  return out;
}

/** Gateway of the default interface (or of any interface). */
export function defaultGateway(interfaces: NetInterface[]): string | null {
  const ordered = [...interfaces].sort((a, b) => Number(b.isDefault) - Number(a.isDefault));
  for (const iface of ordered) {
    const gw = iface.gateway?.ipv4[0];
    if (gw) return gw;
  }
  return null;
}

/**
 * Star layout: the gateway in the middle, every other device on rings
 * around it with an edge to the gateway. The real switch topology is not
 * known (that would need SNMP/LLDP), so the map is a logical view.
 */
export function buildMap(input: MapInput): { nodes: MapNode[]; edges: MapEdge[] } {
  const gatewayIp = defaultGateway(input.interfaces);
  const ownIps = new Set(input.interfaces.flatMap((i) => i.ipv4.map((a) => a.address)));
  const risk = new Map(input.risks.map((r) => [r.ip, r.level]));
  const ports = new Map<string, number[]>();
  for (const s of input.services) {
    ports.set(s.ip, [...(ports.get(s.ip) ?? []), s.port]);
  }

  const toData = (host: Host): MapNodeData => {
    const isGateway = host.ip === gatewayIp;
    const openPorts = (ports.get(host.ip) ?? []).sort((a, b) => a - b);
    return {
      ip: host.ip,
      label: host.displayName ?? host.vendor ?? host.ip,
      kind: classifyDevice(host, openPorts, isGateway),
      risk: risk.get(host.ip) ?? "none",
      isSelf: ownIps.has(host.ip) || host.sources.includes("local"),
      isGateway,
      vendor: host.vendor,
      openPorts,
    };
  };

  const hosts = [...input.hosts].sort((a, b) => ipValue(a.ip) - ipValue(b.ip));
  const gatewayHost = hosts.find((h) => h.ip === gatewayIp);
  const centerId = gatewayIp ?? NETWORK_NODE_ID;
  const center: MapNode = {
    id: centerId,
    type: "device",
    position: { x: 0, y: 0 },
    data: gatewayHost
      ? toData(gatewayHost)
      : {
          ip: gatewayIp ?? "",
          label: gatewayIp ?? "",
          kind: gatewayIp ? "router" : "unknown",
          risk: "none",
          isSelf: false,
          isGateway: gatewayIp != null,
          vendor: null,
          openPorts: [],
        },
  };

  const others = hosts
    .filter((h) => h.ip !== gatewayIp)
    .map(toData)
    .filter((d) => !input.riskyOnly || d.isSelf || d.risk !== "none");
  const positions = ringPositions(others.length);
  const nodes: MapNode[] = [
    center,
    ...others.map((data, i) => ({ id: data.ip, type: "device" as const, position: positions[i], data })),
  ];
  const edges: MapEdge[] = others.map((d) => ({
    id: `${centerId}-${d.ip}`,
    source: centerId,
    target: d.ip,
    type: "straight",
  }));
  return { nodes, edges };
}
