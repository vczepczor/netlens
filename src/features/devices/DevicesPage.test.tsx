import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { DevicesPage } from "@/features/devices/DevicesPage";
import i18n from "@/i18n";
import { commands, type DiscoveryEvent, type Host } from "@/lib/bindings";
import { FakeChannel } from "@/test/tauri-mocks";

vi.mock("@tauri-apps/api/core", async () => ({
  Channel: (await import("@/test/tauri-mocks")).FakeChannel,
}));

vi.mock("@/lib/bindings", () => ({
  commands: {
    suggestedTargets: vi.fn(),
    lastDiscovery: vi.fn(),
    startDiscovery: vi.fn(),
    hostServices: vi.fn().mockResolvedValue([]),
    hostFindings: vi.fn().mockResolvedValue([]),
    hostOsGuess: vi.fn().mockResolvedValue(null),
    cancelOperation: vi.fn().mockResolvedValue(true),
    getAppInfo: vi.fn(),
  },
}));

const host = (ip: string, over: Partial<Host> = {}): Host => ({
  ip,
  mac: null,
  vendor: null,
  randomMac: false,
  displayName: null,
  names: [],
  sources: ["icmp"],
  services: [],
  latencyMs: 2.5,
  firstSeenMs: 1_700_000_000_000,
  lastSeenMs: 1_700_000_000_000,
  ...over,
});

const ROUTER = host("192.168.1.1", {
  mac: "78:8c:b5:26:27:32",
  vendor: "TP-Link Systems Inc",
  displayName: "router.lan",
  names: [{ name: "router.lan", source: "dns" }],
  sources: ["arp", "ssdp", "dns"],
  services: [{ source: "ssdp", name: "urn:schemas-upnp-org:device:InternetGatewayDevice:1", detail: "Archer C80" }],
  latencyMs: null,
});
const PHONE = host("192.168.1.50", { mac: "ae:cc:72:db:49:49", randomMac: true, sources: ["icmp", "arp"] });

function renderPage() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter>
        <DevicesPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("DevicesPage", () => {
  beforeEach(async () => {
    vi.clearAllMocks();
    await i18n.changeLanguage("cs");
    vi.mocked(commands.suggestedTargets).mockResolvedValue([
      { cidr: "192.168.1.0/24", interface: "Ethernet", address: "192.168.1.10", isDefault: true, isLocal: true },
    ]);
    vi.mocked(commands.getAppInfo).mockResolvedValue({ version: "0.1.0", os: "windows", privilegeMode: "standard" });
    vi.mocked(commands.lastDiscovery).mockResolvedValue({
      scan: { id: 1, kind: "discovery", target: "192.168.1.0/24", status: "completed", startedMs: 1_700_000_000_000, finishedMs: 1_700_000_010_000 },
      hosts: [ROUTER, PHONE],
    });
  });

  it("shows the last saved scan, filters and expands a device", async () => {
    const user = userEvent.setup();
    renderPage();

    expect(await screen.findByText("router.lan")).toBeInTheDocument();
    expect(screen.getByText("TP-Link Systems Inc")).toBeInTheDocument();
    expect(screen.getByText("náhodná")).toBeInTheDocument();
    expect(screen.getByLabelText("Rozsah")).toHaveValue("192.168.1.0/24");

    await user.type(screen.getByLabelText("Hledat (IP, jméno, výrobce, MAC)…"), "tp-link");
    expect(screen.queryByText("192.168.1.50")).not.toBeInTheDocument();

    await user.click(screen.getByText("router.lan"));
    const detail = await screen.findByTestId("detail-192.168.1.1");
    expect(within(detail).getByText(/InternetGatewayDevice/)).toBeInTheDocument();
    expect(within(detail).getByRole("button", { name: /Skenovat porty/ })).toBeInTheDocument();
    expect(within(detail).queryByTestId("device-os-192.168.1.1")).not.toBeInTheDocument();
  });

  it("shows the OS guess from a SYN scan with its evidence", async () => {
    vi.mocked(commands.hostOsGuess).mockResolvedValue({
      family: "windows",
      confidence: "low",
      rule: "windows",
      ttl: 128,
      initialTtl: 128,
      window: 65535,
      options: "M,N,W,N,N,S",
    });
    const user = userEvent.setup();
    renderPage();
    await user.click(await screen.findByText("router.lan"));
    const os = await screen.findByTestId("device-os-192.168.1.1");
    expect(os).toHaveTextContent("Odhad systému");
    expect(os).toHaveTextContent("Windows");
    expect(os).toHaveTextContent("nízká jistota");
    expect(os).toHaveTextContent("TTL 128 (výchozí 128), okno 65535, volby TCP M,N,W,N,N,S");
  });

  it("streams a running scan into the table", async () => {
    let channel: FakeChannel<DiscoveryEvent> | undefined;
    vi.mocked(commands.startDiscovery).mockImplementation(async (_t, _o, _c, ch) => {
      channel = ch as unknown as FakeChannel<DiscoveryEvent>;
      return 5;
    });
    vi.mocked(commands.lastDiscovery).mockResolvedValue(null);
    const user = userEvent.setup();
    renderPage();

    expect(await screen.findByText("Zatím žádný sken. Vyber rozsah a spusť první.")).toBeInTheDocument();
    await screen.findByDisplayValue("192.168.1.0/24");
    await user.click(screen.getByRole("checkbox", { name: "NetBIOS" }));
    await user.click(screen.getByRole("button", { name: /Spustit sken/ }));

    expect(commands.startDiscovery).toHaveBeenCalledWith(
      "192.168.1.0/24",
      expect.objectContaining({ netbios: false, ping: true, arpSweep: false }),
      false,
      expect.anything(),
    );

    act(() => {
      channel?.emit({ type: "started", scanId: 9, target: "192.168.1.0/24", total: 254 });
      channel?.emit({ type: "progress", phase: "sweep", done: 64, total: 254 });
      channel?.emit({ type: "host", host: host("192.168.1.20") });
    });
    expect(await screen.findByText("192.168.1.20")).toBeInTheDocument();
    expect(screen.getByTestId("scan-progress")).toHaveTextContent("Ping sweep");
    expect(screen.getByTestId("scan-progress")).toHaveTextContent("64 / 254");

    await user.click(screen.getByRole("button", { name: /Zrušit/ }));
    expect(commands.cancelOperation).toHaveBeenCalledWith(5);
  });

  it("asks for confirmation before scanning a public range", async () => {
    vi.mocked(commands.startDiscovery)
      .mockRejectedValueOnce({ code: "scope.requires_confirmation", message: "target 8.8.8.1 requires confirmation" })
      .mockResolvedValueOnce(6);
    const user = userEvent.setup();
    renderPage();

    // Wait for the default subnet to be prefilled, then replace it.
    const input = await screen.findByDisplayValue("192.168.1.0/24");
    await user.clear(input);
    await user.type(input, "8.8.8.0/30");
    await user.click(screen.getByRole("button", { name: /Spustit sken/ }));

    const dialog = await screen.findByRole("dialog");
    expect(dialog).toHaveTextContent("8.8.8.0/30");
    const run = within(dialog).getByRole("button", { name: "Spustit sken" });
    expect(run).toBeDisabled();

    await user.click(within(dialog).getByRole("checkbox"));
    await user.click(run);

    expect(commands.startDiscovery).toHaveBeenLastCalledWith("8.8.8.0/30", expect.anything(), true, expect.anything());
  });

  it("offers the ARP sweep only in extended mode", async () => {
    vi.mocked(commands.startDiscovery).mockResolvedValue(7);
    const user = userEvent.setup();
    const { unmount } = renderPage();
    const locked = await screen.findByRole("checkbox", { name: /ARP sweep/ });
    expect(locked).toBeDisabled();
    expect(screen.getByRole("link", { name: "Jak ho zapnout" })).toBeInTheDocument();
    unmount();

    vi.mocked(commands.getAppInfo).mockResolvedValue({ version: "0.1.0", os: "windows", privilegeMode: "extended" });
    renderPage();
    const sweep = await screen.findByRole("checkbox", { name: /ARP sweep/ });
    await vi.waitFor(() => expect(sweep).toBeEnabled());
    await screen.findByDisplayValue("192.168.1.0/24");
    await user.click(sweep);
    await user.click(screen.getByRole("button", { name: /Spustit sken/ }));
    expect(commands.startDiscovery).toHaveBeenCalledWith(
      "192.168.1.0/24",
      expect.objectContaining({ arpSweep: true }),
      false,
      expect.anything(),
    );
  });
});
