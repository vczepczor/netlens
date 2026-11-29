import { describe, expect, it } from "vitest";

import { NETWORK_NODE_ID, buildMap, classifyDevice, defaultGateway, ringPositions } from "@/features/map/model";
import type { Host, HostRisk, NetInterface, PortService } from "@/lib/bindings";

const host = (ip: string, over: Partial<Host> = {}): Host => ({
  ip,
  mac: null,
  vendor: null,
  randomMac: false,
  displayName: null,
  names: [],
  sources: ["icmp"],
  services: [],
  latencyMs: null,
  firstSeenMs: null,
  lastSeenMs: null,
  ...over,
});

const iface = (ip: string, gateway: string | null): NetInterface => ({
  index: 1,
  name: "eth0",
  displayName: "Ethernet",
  description: null,
  kind: "Ethernet",
  mac: "02:00:00:00:00:10",
  ipv4: [{ address: ip, prefix: 24 }],
  ipv6: [],
  isUp: true,
  isLoopback: false,
  isDefault: gateway != null,
  gateway: gateway ? { ipv4: [gateway], ipv6: [], mac: null } : null,
  dnsServers: [],
  mtu: null,
});

const port = (ip: string, p: number) => ({ ip, port: p }) as PortService;

const risk = (ip: string, level: HostRisk["level"]): HostRisk => ({
  ip,
  score: 50,
  level,
  counts: { critical: 0, high: 1, medium: 0, low: 0, info: 0 },
  highest: "high",
});

describe("classifyDevice", () => {
  it("recognises common device types", () => {
    expect(classifyDevice(host("192.168.1.1"), [], true)).toBe("router");
    expect(classifyDevice(host("192.168.1.9"), [9100], false)).toBe("printer");
    expect(classifyDevice(host("192.168.1.9", { services: [{ source: "mdns", name: "_ipp._tcp", detail: null }] }), [], false)).toBe(
      "printer",
    );
    expect(classifyDevice(host("192.168.1.9", { vendor: "Synology Incorporated" }), [445], false)).toBe("nas");
    expect(
      classifyDevice(host("192.168.1.9", { services: [{ source: "mdns", name: "_googlecast._tcp", detail: null }] }), [], false),
    ).toBe("media");
    expect(classifyDevice(host("192.168.1.9", { vendor: "Espressif Inc." }), [80], false)).toBe("iot");
    expect(classifyDevice(host("192.168.1.9"), [3389], false)).toBe("computer");
    expect(classifyDevice(host("192.168.1.9", { randomMac: true }), [], false)).toBe("mobile");
    expect(classifyDevice(host("192.168.1.9", { vendor: "TP-Link Systems Inc" }), [], false)).toBe("router");
    expect(classifyDevice(host("192.168.1.9"), [], false)).toBe("unknown");
  });
});

describe("ringPositions", () => {
  it("places every node once and grows outward", () => {
    const pos = ringPositions(60);
    expect(pos).toHaveLength(60);
    expect(new Set(pos.map((p) => `${p.x},${p.y}`)).size).toBe(60);
    const radius = (p: { x: number; y: number }) => Math.hypot(p.x, p.y);
    expect(radius(pos[59])).toBeGreaterThan(radius(pos[0]));
    expect(ringPositions(0)).toEqual([]);
  });
});

describe("buildMap", () => {
  const hosts = [
    host("192.168.1.20", { sources: ["local"] }),
    host("192.168.1.1", { displayName: "router.lan" }),
    host("192.168.1.9"),
    host("192.168.1.30", { displayName: "nas" }),
  ];

  it("puts the gateway in the middle and links every device to it", () => {
    const { nodes, edges } = buildMap({
      hosts,
      interfaces: [iface("192.168.1.20", "192.168.1.1")],
      risks: [risk("192.168.1.30", "high")],
      services: [port("192.168.1.9", 9100), port("192.168.1.9", 80)],
      riskyOnly: false,
    });
    expect(nodes[0].id).toBe("192.168.1.1");
    expect(nodes[0].position).toEqual({ x: 0, y: 0 });
    expect(nodes[0].data).toMatchObject({ isGateway: true, kind: "router", label: "router.lan" });
    expect(nodes.map((n) => n.id)).toEqual(["192.168.1.1", "192.168.1.9", "192.168.1.20", "192.168.1.30"]);
    expect(edges).toHaveLength(3);
    expect(edges.every((e) => e.source === "192.168.1.1")).toBe(true);
    const printer = nodes.find((n) => n.id === "192.168.1.9");
    expect(printer?.data).toMatchObject({ kind: "printer", openPorts: [80, 9100] });
    expect(nodes.find((n) => n.id === "192.168.1.20")?.data.isSelf).toBe(true);
    expect(nodes.find((n) => n.id === "192.168.1.30")?.data.risk).toBe("high");
  });

  it("keeps only risky devices and this computer when filtered", () => {
    const { nodes } = buildMap({
      hosts,
      interfaces: [iface("192.168.1.20", "192.168.1.1")],
      risks: [risk("192.168.1.30", "high")],
      services: [],
      riskyOnly: true,
    });
    expect(nodes.map((n) => n.id)).toEqual(["192.168.1.1", "192.168.1.20", "192.168.1.30"]);
  });

  it("uses a placeholder centre without a gateway", () => {
    const { nodes, edges } = buildMap({
      hosts: [host("10.0.0.5")],
      interfaces: [iface("10.0.0.2", null)],
      risks: [],
      services: [],
      riskyOnly: false,
    });
    expect(nodes[0].id).toBe(NETWORK_NODE_ID);
    expect(nodes[0].data.ip).toBe("");
    expect(edges[0]).toMatchObject({ source: NETWORK_NODE_ID, target: "10.0.0.5" });
    expect(defaultGateway([iface("10.0.0.2", null)])).toBeNull();
  });
});
