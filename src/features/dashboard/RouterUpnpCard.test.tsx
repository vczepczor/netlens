import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { RouterUpnpCard } from "@/features/dashboard/RouterUpnpCard";
import i18n from "@/i18n";
import {
  commands,
  type Finding,
  type PortMapping,
  type RouterUpnp,
  type UpnpCheck,
  type UpnpCheckEvent,
} from "@/lib/bindings";
import { FakeChannel } from "@/test/tauri-mocks";

vi.mock("@tauri-apps/api/core", async () => ({
  Channel: (await import("@/test/tauri-mocks")).FakeChannel,
}));

vi.mock("@/lib/bindings", () => ({
  commands: {
    lastUpnpCheck: vi.fn(),
    startUpnpCheck: vi.fn(),
    cancelOperation: vi.fn().mockResolvedValue(true),
    listFindings: vi.fn(),
    lastDiscovery: vi.fn(),
    securitySummary: vi.fn(),
  },
}));

const mapping = (over: Partial<PortMapping>): PortMapping => ({
  externalPort: 8080,
  protocol: "TCP",
  internalClient: "192.168.1.30",
  internalPort: 8080,
  description: "Plex",
  enabled: true,
  leaseSeconds: 0,
  remoteHost: "",
  isNew: false,
  ...over,
});

const router = (over: Partial<RouterUpnp>): RouterUpnp => ({
  found: true,
  routerIp: "192.168.1.1",
  name: "Archer C80",
  model: "TP-Link Archer C80",
  externalIp: "203.0.113.7",
  nat: "public",
  mappings: [],
  complete: true,
  ...over,
});

const check = (r: RouterUpnp): UpnpCheck => ({ scanId: 9, checkedMs: 1_700_000_000_000, router: r });

const finding = (ruleId: string, port: number, severity: Finding["severity"]): Finding => ({
  id: port,
  ruleId,
  severity,
  confidence: "high",
  hostIp: "192.168.1.1",
  port,
  protocol: "tcp",
  evidence: [],
  notes: [],
  cveIds: [],
  kev: false,
  status: "new",
  firstSeenMs: null,
  lastSeenMs: null,
});

function renderCard() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter>
        <RouterUpnpCard />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("RouterUpnpCard", () => {
  beforeEach(async () => {
    vi.clearAllMocks();
    vi.mocked(commands.lastUpnpCheck).mockResolvedValue(null);
    vi.mocked(commands.listFindings).mockResolvedValue([]);
    vi.mocked(commands.lastDiscovery).mockResolvedValue(null);
    await i18n.changeLanguage("en");
  });

  it("explains the check before the first run", async () => {
    renderCard();
    expect(await screen.findByText(/Read-only – nothing on the router is changed/)).toBeInTheDocument();
  });

  it("does not call an unreadable router safe", async () => {
    vi.mocked(commands.lastUpnpCheck).mockResolvedValue(
      check(router({ found: false, routerIp: null, complete: false })),
    );
    renderCard();
    expect(await screen.findByTestId("upnp-unreadable")).toBeInTheDocument();
    expect(screen.queryByTestId("upnp-not-found")).not.toBeInTheDocument();
  });

  it("praises a router without UPnP", async () => {
    vi.mocked(commands.lastUpnpCheck).mockResolvedValue(check(router({ found: false, routerIp: null })));
    renderCard();
    expect(await screen.findByTestId("upnp-not-found")).toHaveTextContent("does not answer UPnP");
  });

  it("says when UPnP is on but nothing is open, and why the WAN address is unknown", async () => {
    vi.mocked(commands.lastUpnpCheck).mockResolvedValue(check(router({ externalIp: null, nat: "unknown" })));
    renderCard();
    expect(await screen.findByTestId("upnp-no-mappings")).toBeInTheDocument();
    expect(screen.getByTestId("upnp-wan-unknown")).toHaveTextContent("access point mode");
    expect(screen.getByText("TP-Link Archer C80", { exact: false })).toBeInTheDocument();
  });

  it("lists mappings with risk, new and disabled badges and device names", async () => {
    vi.mocked(commands.lastUpnpCheck).mockResolvedValue(
      check(
        router({
          mappings: [
            mapping({ externalPort: 3389, internalPort: 3389, internalClient: "192.168.1.20", isNew: true }),
            mapping({ leaseSeconds: 7500 }),
            mapping({ externalPort: 445, internalPort: 445, enabled: false }),
          ],
        }),
      ),
    );
    vi.mocked(commands.listFindings).mockResolvedValue([
      finding("upnp-risky-port-mapping", 3389, "high"),
      finding("upnp-port-mapping", 8080, "medium"),
    ]);
    vi.mocked(commands.lastDiscovery).mockResolvedValue({
      scan: { id: 1, kind: "discovery", target: "192.168.1.0/24", status: "completed", startedMs: 0, finishedMs: 1 },
      hosts: [
        {
          ip: "192.168.1.20",
          mac: null,
          vendor: null,
          randomMac: false,
          displayName: "office-pc",
          names: [],
          sources: [],
          services: [],
        } as never,
      ],
    });
    renderCard();

    const rows = await screen.findAllByTestId("upnp-mapping");
    expect(rows).toHaveLength(3);
    const rdp = within(rows[0]);
    expect(rdp.getByText("TCP 3389")).toBeInTheDocument();
    expect(await rdp.findByText("Risky service")).toBeInTheDocument();
    expect(rdp.getByText("New")).toBeInTheDocument();
    expect(rdp.getByText("office-pc")).toBeInTheDocument();
    expect(rdp.getByText("Never")).toBeInTheDocument();

    const web = within(rows[1]);
    expect(web.queryByText("Risky service")).not.toBeInTheDocument();
    expect(web.getByText("2 h 5 min")).toBeInTheDocument();

    expect(within(rows[2]).getByText("Disabled")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Show findings" })).toHaveAttribute("href", "/findings");
  });

  it("explains double NAT", async () => {
    vi.mocked(commands.lastUpnpCheck).mockResolvedValue(
      check(router({ nat: "cgnat", externalIp: "100.72.1.9", mappings: [mapping({})] })),
    );
    renderCard();
    expect(await screen.findByTestId("upnp-double-nat")).toHaveTextContent("probably not reachable");
  });

  it("runs a check and shows the new result", async () => {
    let channel: FakeChannel<UpnpCheckEvent> | undefined;
    vi.mocked(commands.startUpnpCheck).mockImplementation(async (ch) => {
      channel = ch as unknown as FakeChannel<UpnpCheckEvent>;
      return 4;
    });
    const user = userEvent.setup();
    renderCard();

    await user.click(await screen.findByRole("button", { name: "Check router" }));
    expect(screen.getByRole("button", { name: /Checking/ })).toBeDisabled();

    act(() => {
      channel?.emit({ type: "finished", check: check(router({ found: false, routerIp: null })) });
    });
    expect(await screen.findByTestId("upnp-not-found")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Check router" })).toBeEnabled();
  });

  it("shows a translated error", async () => {
    let channel: FakeChannel<UpnpCheckEvent> | undefined;
    vi.mocked(commands.startUpnpCheck).mockImplementation(async (ch) => {
      channel = ch as unknown as FakeChannel<UpnpCheckEvent>;
      return 4;
    });
    const user = userEvent.setup();
    renderCard();
    await user.click(await screen.findByRole("button", { name: "Check router" }));
    act(() => {
      channel?.emit({ type: "failed", error: { code: "upnp.cancelled", message: "cancelled" } });
    });
    expect(await screen.findByText("The router check was cancelled.")).toBeInTheDocument();
  });
});
