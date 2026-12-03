import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { MyNetworkPage } from "@/features/dashboard/MyNetworkPage";
import i18n from "@/i18n";
import { commands, type NetInterface, type PingEvent } from "@/lib/bindings";
import { FakeChannel } from "@/test/tauri-mocks";

vi.mock("@tauri-apps/api/core", async () => ({
  Channel: (await import("@/test/tauri-mocks")).FakeChannel,
}));

vi.mock("@/lib/bindings", () => ({
  commands: {
    listInterfaces: vi.fn(),
    getAppInfo: vi.fn().mockResolvedValue({ version: "0.1.0", os: "windows", privilegeMode: "standard" }),
    startPing: vi.fn(),
    lastUpnpCheck: vi.fn().mockResolvedValue(null),
    startUpnpCheck: vi.fn(),
    listFindings: vi.fn().mockResolvedValue([]),
    lastDiscovery: vi.fn().mockResolvedValue(null),
    cancelOperation: vi.fn().mockResolvedValue(true),
    securitySummary: vi.fn().mockResolvedValue({
      score: 50,
      level: "high",
      counts: { critical: 0, high: 1, medium: 0, low: 0, info: 0 },
      open: 1,
      kev: 0,
      ignored: 0,
      resolved: 0,
      hosts: [],
    }),
  },
}));

const iface = (over: Partial<NetInterface>): NetInterface => ({
  index: 1,
  name: "eth0",
  displayName: "Ethernet",
  description: null,
  kind: "Ethernet",
  mac: "6c:4b:90:00:00:01",
  ipv4: [{ address: "192.168.1.20", prefix: 24 }],
  ipv6: [],
  isUp: true,
  isLoopback: false,
  isDefault: false,
  gateway: null,
  dnsServers: [],
  mtu: 1500,
  ...over,
});

const INTERFACES: NetInterface[] = [
  iface({
    isDefault: true,
    gateway: { ipv4: ["192.168.1.1"], ipv6: [], mac: null },
    dnsServers: ["192.168.1.1", "8.8.8.8"],
  }),
  iface({ index: 2, name: "vbox", displayName: "VirtualBox", ipv4: [{ address: "192.168.56.1", prefix: 24 }] }),
  iface({ index: 3, name: "lo", displayName: "Loopback", kind: "Loopback", isLoopback: true, mac: null }),
];

function renderPage() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter>
        <MyNetworkPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("MyNetworkPage", () => {
  beforeEach(async () => {
    vi.clearAllMocks();
    vi.mocked(commands.listInterfaces).mockResolvedValue(INTERFACES);
    await i18n.changeLanguage("cs");
  });

  it("shows the default connection and other active interfaces", async () => {
    const user = userEvent.setup();
    renderPage();

    expect(await screen.findByText("192.168.1.20/24")).toBeInTheDocument();
    expect(screen.getAllByText("192.168.1.1").length).toBeGreaterThan(0);
    expect(screen.getByText("8.8.8.8")).toBeInTheDocument();
    expect(screen.getByText("VirtualBox")).toBeInTheDocument();
    // Loopback is hidden until "show inactive" is checked.
    expect(screen.queryByText("Loopback")).not.toBeInTheDocument();
    await user.click(screen.getByLabelText("Zobrazit i neaktivní a loopback"));
    expect(screen.getAllByText("Loopback").length).toBeGreaterThan(0);
  });

  it("suggests TCP when the gateway does not answer ping", async () => {
    let channel: FakeChannel<PingEvent> | undefined;
    vi.mocked(commands.startPing).mockImplementation(async (_t, _o, ch) => {
      channel = ch as unknown as FakeChannel<PingEvent>;
      return 1;
    });
    const user = userEvent.setup();
    renderPage();

    await user.click(await screen.findByRole("button", { name: /Otestovat bránu/ }));
    expect(commands.startPing).toHaveBeenCalledWith(
      "192.168.1.1",
      expect.objectContaining({ method: { kind: "auto" } }),
      expect.anything(),
    );

    act(() => {
      channel?.emit({
        type: "finished",
        stats: { sent: 5, received: 0, lossPercent: 100, minMs: null, avgMs: null, maxMs: null, jitterMs: null },
        cancelled: false,
      });
    });

    expect(await screen.findByText("Brána neodpověděla na ping.")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Zkusit TCP (port 80)" }));
    expect(commands.startPing).toHaveBeenLastCalledWith(
      "192.168.1.1",
      expect.objectContaining({ method: { kind: "tcp", port: 80 } }),
      expect.anything(),
    );
  });
});
