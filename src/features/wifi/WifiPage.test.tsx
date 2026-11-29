import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { WifiPage } from "@/features/wifi/WifiPage";
import i18n from "@/i18n";
import { commands, type WifiNetwork, type WifiScan } from "@/lib/bindings";
import { groupBySsid, sortNetworks } from "@/lib/wifi";

vi.mock("@/lib/bindings", () => ({ commands: { wifiScan: vi.fn() } }));

const net = (ssid: string | null, last: number, over: Partial<WifiNetwork> = {}): WifiNetwork => ({
  ssid,
  bssid: `02:00:00:00:00:${last.toString(16).padStart(2, "0")}`,
  band: "band2",
  channel: 6,
  frequencyMhz: 2437,
  rssiDbm: -60,
  signalPercent: 80,
  security: "wpa2",
  enterprise: false,
  ciphers: ["ccmp"],
  wps: false,
  generation: "Wi-Fi 6",
  connected: false,
  ...over,
});

const HOME = net("home", 1, { connected: true, rssiDbm: -50, security: "wpaWpa2", wps: true });
const SCAN: WifiScan = {
  adapters: [
    {
      name: "Intel Wi-Fi 6 AX201",
      connection: { ssid: "home", bssid: HOME.bssid, signalPercent: 100, rxRateMbps: 573, txRateMbps: 480 },
    },
  ],
  networks: [
    HOME,
    net("home", 2, { band: "band5", channel: 36, rssiDbm: -55 }),
    net("cafe", 3, { security: "open", rssiDbm: -70 }),
    net(null, 4, { rssiDbm: -85 }),
  ],
  refreshed: false,
  advice: [
    {
      code: "legacyWpa",
      severity: "medium",
      confidence: "high",
      ssid: "home",
      channel: 6,
      suggestedChannel: null,
      count: null,
    },
    {
      code: "crowdedChannel",
      severity: "info",
      confidence: "medium",
      ssid: "home",
      channel: 6,
      suggestedChannel: 11,
      count: 4,
    },
  ],
  channels: [
    { band: "band2", channel: 6, networks: 3, strongestDbm: -50, own: true },
    { band: "band5", channel: 36, networks: 1, strongestDbm: -55, own: false },
  ],
};

function renderPage() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <WifiPage />
    </QueryClientProvider>,
  );
}

describe("WifiPage", () => {
  beforeEach(async () => {
    vi.clearAllMocks();
    await i18n.changeLanguage("cs");
  });

  it("shows the connection, advice and nearby networks", async () => {
    vi.mocked(commands.wifiScan).mockResolvedValue(SCAN);
    const user = userEvent.setup();
    renderPage();

    const conn = await screen.findByTestId("wifi-connection");
    expect(conn).toHaveTextContent("home");
    expect(conn).toHaveTextContent("WPA/WPA2");
    expect(conn).toHaveTextContent("příjem 573 / odesílání 480 Mbit/s");

    const advice = screen.getByTestId("wifi-advice");
    expect(within(advice).getByText("Povolené staré WPA / TKIP")).toBeInTheDocument();
    expect(within(advice).getByText(/Méně obsazený je teď kanál 11/)).toBeInTheDocument();
    expect(within(advice).getByText("jistota: střední")).toBeInTheDocument();

    // Grouped by SSID: home (2 access points), cafe, hidden.
    expect(screen.getByText("Okolní sítě (4 vysílačů)")).toBeInTheDocument();
    expect(screen.getAllByRole("row")).toHaveLength(4);
    expect(screen.getByText("skrytá síť", { selector: "span" })).toBeInTheDocument();
    expect(screen.getByText("Otevřená")).toBeInTheDocument();

    await user.click(screen.getByLabelText("Seskupit podle názvu sítě"));
    expect(screen.getAllByRole("row")).toHaveLength(5);
    expect(commands.wifiScan).toHaveBeenCalledWith(false);
  });

  it("asks for a fresh scan", async () => {
    vi.mocked(commands.wifiScan).mockResolvedValue(SCAN);
    const user = userEvent.setup();
    renderPage();
    await screen.findByTestId("wifi-connection");
    await user.click(screen.getByRole("button", { name: /Nový sken/ }));
    expect(commands.wifiScan).toHaveBeenLastCalledWith(true);
  });

  it("explains a missing Wi-Fi adapter", async () => {
    vi.mocked(commands.wifiScan).mockRejectedValue({ code: "wifi.no_adapter", message: "this computer has no Wi-Fi adapter" });
    renderPage();
    expect(await screen.findByText("Tento počítač nemá Wi-Fi adaptér.")).toBeInTheDocument();
  });
});

describe("wifi helpers", () => {
  it("groups by SSID with the strongest access point and sorts", () => {
    const groups = groupBySsid(SCAN.networks);
    expect(groups.map((g) => [g.ssid, g.accessPoints])).toEqual([
      ["home", 2],
      ["cafe", 1],
      [null, 1],
    ]);
    expect(groups[0].best.connected).toBe(true);
    const bySsid = sortNetworks(SCAN.networks, "ssid").map((n) => n.ssid);
    expect(bySsid).toEqual(["cafe", "home", "home", null]);
    const byChannel = sortNetworks(SCAN.networks, "channel").map((n) => n.channel);
    expect(byChannel).toEqual([6, 6, 6, 36]);
  });
});
