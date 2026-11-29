import type { ReactNode } from "react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { MapPage } from "@/features/map/MapPage";
import i18n from "@/i18n";
import { commands, type Host } from "@/lib/bindings";

// React Flow needs real layout (ResizeObserver, sizes); render nodes as a plain list instead.
vi.mock("@xyflow/react", () => ({
  ReactFlow: ({
    nodes,
    nodeTypes,
    onNodeClick,
    children,
  }: {
    nodes: { id: string; data: unknown }[];
    nodeTypes: Record<string, (p: { data: unknown; selected: boolean }) => ReactNode>;
    onNodeClick: (e: unknown, n: { id: string }) => void;
    children?: ReactNode;
  }) => {
    const Device = nodeTypes.device;
    return (
      <div>
        {nodes.map((n) => (
          <button key={n.id} type="button" onClick={(e) => onNodeClick(e, n)}>
            <Device data={n.data} selected={false} />
          </button>
        ))}
        {children}
      </div>
    );
  },
  Background: () => null,
  Controls: () => null,
  Handle: () => null,
  Position: { Top: "top", Bottom: "bottom" },
}));

vi.mock("@/lib/bindings", () => ({
  commands: {
    lastDiscovery: vi.fn(),
    listInterfaces: vi.fn(),
    securitySummary: vi.fn(),
    lastPortScan: vi.fn(),
    hostOsGuess: vi.fn().mockResolvedValue(null),
  },
}));

const host = (ip: string, over: Partial<Host> = {}): Host => ({
  ip,
  mac: null,
  vendor: null,
  randomMac: false,
  displayName: null,
  names: [],
  sources: ["arp"],
  services: [],
  latencyMs: null,
  firstSeenMs: null,
  lastSeenMs: null,
  ...over,
});

function renderPage() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter>
        <MapPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("MapPage", () => {
  beforeEach(async () => {
    vi.clearAllMocks();
    await i18n.changeLanguage("cs");
    vi.mocked(commands.listInterfaces).mockResolvedValue([
      {
        index: 1,
        name: "eth0",
        displayName: "Ethernet",
        description: null,
        kind: "Ethernet",
        mac: null,
        ipv4: [{ address: "192.168.1.20", prefix: 24 }],
        ipv6: [],
        isUp: true,
        isLoopback: false,
        isDefault: true,
        gateway: { ipv4: ["192.168.1.1"], ipv6: [], mac: null },
        dnsServers: [],
        mtu: null,
      },
    ]);
    vi.mocked(commands.securitySummary).mockResolvedValue({
      score: 70,
      level: "high",
      counts: { critical: 0, high: 2, medium: 0, low: 0, info: 0 },
      open: 2,
      kev: 0,
      ignored: 0,
      resolved: 0,
      hosts: [
        { ip: "192.168.1.9", score: 70, level: "high", counts: { critical: 0, high: 2, medium: 0, low: 0, info: 0 }, highest: "high" },
      ],
    });
    vi.mocked(commands.lastPortScan).mockResolvedValue(null);
  });

  it("asks for a device discovery when nothing was found yet", async () => {
    vi.mocked(commands.lastDiscovery).mockResolvedValue(null);
    renderPage();
    expect(await screen.findByText("Zatím žádná zařízení. Nejdřív spusť hledání zařízení.")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Přejít na Zařízení" })).toHaveAttribute("href", "/devices");
  });

  it("draws the gateway, this computer and devices and opens a detail panel", async () => {
    vi.mocked(commands.lastDiscovery).mockResolvedValue({
      scan: { id: 1, kind: "discovery", target: "192.168.1.0/24", status: "completed", startedMs: 1, finishedMs: 2 },
      hosts: [
        host("192.168.1.1", { displayName: "router.lan" }),
        host("192.168.1.9", { displayName: "tiskarna", vendor: "Brother Industries" }),
        host("192.168.1.20", { sources: ["local"] }),
      ],
    });
    const user = userEvent.setup();
    renderPage();

    const gateway = await screen.findByTestId("map-node-192.168.1.1");
    expect(gateway).toHaveTextContent("Brána");
    expect(screen.getByTestId("map-node-192.168.1.20")).toHaveTextContent("Tento počítač");

    await user.click(screen.getByTestId("map-node-192.168.1.9"));
    const panel = await screen.findByTestId("map-panel");
    expect(within(panel).getByText("Tiskárna")).toBeInTheDocument();
    expect(within(panel).getByText("vysoké riziko")).toBeInTheDocument();
    expect(within(panel).getByRole("link", { name: /Zobrazit nálezy \(2\)/ })).toHaveAttribute(
      "href",
      "/findings?host=192.168.1.9",
    );
    expect(within(panel).getByRole("link", { name: /Skenovat porty/ })).toHaveAttribute("href", "/scan?target=192.168.1.9");
  });
});
