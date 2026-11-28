import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { createMemoryRouter, RouterProvider } from "react-router";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { HistoryPage } from "@/features/history/HistoryPage";
import { ScanDetailPage } from "@/features/history/ScanDetailPage";
import i18n from "@/i18n";
import { commands, type Host, type ScanDetail, type ScanDiff, type ScanSummary } from "@/lib/bindings";
import { formatDuration } from "@/lib/history";

vi.mock("@/lib/bindings", () => ({
  commands: {
    listScans: vi.fn(),
    scanDetail: vi.fn(),
    scanDiff: vi.fn(),
    deleteScan: vi.fn().mockResolvedValue(true),
    lastDiscovery: vi.fn().mockResolvedValue(null),
    lastPortScan: vi.fn().mockResolvedValue(null),
    securityRules: vi.fn().mockResolvedValue([]),
    listSchedules: vi.fn().mockResolvedValue([]),
    suggestedTargets: vi.fn().mockResolvedValue([]),
  },
}));

const START = 1_700_000_000_000;

const DISCOVERY: ScanSummary = {
  scan: {
    id: 2,
    kind: "discovery",
    target: "192.168.1.0/24",
    status: "completed",
    startedMs: START,
    finishedMs: START + 65_000,
  },
  hostCount: 7,
  serviceCount: 0,
  findingCount: 0,
};

const PORTS: ScanSummary = {
  scan: { id: 1, kind: "ports", target: "192.168.1.1", status: "cancelled", startedMs: START - 1000, finishedMs: null },
  hostCount: 1,
  serviceCount: 3,
  findingCount: 2,
};

const HOST: Host = {
  ip: "192.168.1.1",
  mac: "aa:bb:cc:00:00:01",
  vendor: "Example Corp",
  randomMac: false,
  displayName: "router.lan",
  names: [],
  services: [],
  sources: ["icmp"],
  latencyMs: 1.2,
  firstSeenMs: START,
  lastSeenMs: START,
};

const DETAIL: ScanDetail = { scan: DISCOVERY.scan, hosts: [HOST], services: [], findings: [] };

function renderAt(path: string) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const router = createMemoryRouter(
    [
      { path: "/history", Component: HistoryPage },
      { path: "/history/:scanId", Component: ScanDetailPage },
    ],
    { initialEntries: [path] },
  );
  render(
    <QueryClientProvider client={client}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
  return router;
}

describe("HistoryPage", () => {
  beforeEach(async () => {
    await i18n.changeLanguage("en");
    vi.mocked(commands.listScans).mockReset().mockResolvedValue([DISCOVERY, PORTS]);
    vi.mocked(commands.scanDetail).mockReset().mockResolvedValue(DETAIL);
    vi.mocked(commands.deleteScan).mockClear();
  });

  it("lists saved scans with their results", async () => {
    renderAt("/history");
    const row = await screen.findByTestId("scan-row-2");
    expect(within(row).getByText("Device discovery")).toBeInTheDocument();
    expect(within(row).getByText("192.168.1.0/24")).toBeInTheDocument();
    expect(within(row).getByText("1 min 5 s")).toBeInTheDocument();
    expect(within(row).getByText("Completed")).toBeInTheDocument();
    expect(within(row).getByText("7")).toBeInTheDocument();

    const ports = screen.getByTestId("scan-row-1");
    expect(within(ports).getByText("Port scan")).toBeInTheDocument();
    expect(within(ports).getByText("Cancelled")).toBeInTheDocument();
    expect(within(ports).getByText("3")).toBeInTheDocument();
    expect(commands.listScans).toHaveBeenCalledWith(null, 50, null);
  });

  it("filters by scan type", async () => {
    renderAt("/history");
    await screen.findByTestId("scan-row-2");
    await userEvent.selectOptions(screen.getByLabelText("Scan type"), "ports");
    expect(commands.listScans).toHaveBeenLastCalledWith("ports", 50, null);
  });

  it("shows an empty state", async () => {
    vi.mocked(commands.listScans).mockResolvedValue([]);
    renderAt("/history");
    expect(await screen.findByText("No scans yet")).toBeInTheDocument();
  });

  it("deletes a scan after confirmation", async () => {
    renderAt("/history");
    const row = await screen.findByTestId("scan-row-2");
    await userEvent.click(within(row).getByRole("button", { name: "Delete scan" }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(/Device discovery – 192\.168\.1\.0\/24/)).toBeInTheDocument();
    await userEvent.click(within(dialog).getByRole("button", { name: "Delete" }));
    expect(commands.deleteScan).toHaveBeenCalledWith(2);
  });

  it("opens the scan detail on click", async () => {
    const router = renderAt("/history");
    await userEvent.click(await screen.findByTestId("scan-row-2"));
    expect(router.state.location.pathname).toBe("/history/2");
    expect(await screen.findByText("Devices found (1)")).toBeInTheDocument();
    expect(screen.getByText("192.168.1.1")).toBeInTheDocument();
    expect(commands.scanDetail).toHaveBeenCalledWith(2);
  });

  it("explains a scan that no longer exists", async () => {
    vi.mocked(commands.scanDetail).mockResolvedValue(null);
    renderAt("/history/99");
    expect(await screen.findByText(/no longer in the history/)).toBeInTheDocument();
  });
});

const EMPTY_DIFF: ScanDiff = {
  scan: DISCOVERY.scan,
  base: null,
  removalsKnown: false,
  findingsCompared: false,
  addedHosts: [],
  missingHosts: [],
  movedHosts: [],
  openedPorts: [],
  closedPorts: [],
  changedServices: [],
  newFindings: [],
  resolvedFindings: [],
};

describe("ScanChanges", () => {
  beforeEach(async () => {
    await i18n.changeLanguage("en");
    vi.mocked(commands.listScans).mockReset().mockResolvedValue([DISCOVERY, PORTS]);
    vi.mocked(commands.scanDiff).mockReset();
    vi.mocked(commands.scanDetail).mockReset().mockResolvedValue(DETAIL);
  });

  it("shows what changed against the previous scan", async () => {
    vi.mocked(commands.scanDetail).mockResolvedValue({ ...DETAIL, scan: PORTS.scan });
    vi.mocked(commands.scanDiff).mockResolvedValue({
      ...EMPTY_DIFF,
      scan: PORTS.scan,
      base: { ...PORTS.scan, id: 0, status: "completed" },
      findingsCompared: true,
      openedPorts: [{ ip: "192.168.1.1", port: 8080, protocol: "tcp", service: { name: "http", product: null, version: null } }],
      changedServices: [
        {
          ip: "192.168.1.1",
          port: 22,
          protocol: "tcp",
          before: { name: "ssh", product: "OpenSSH", version: "9.6p1" },
          after: { name: "ssh", product: "OpenSSH", version: "9.7p1" },
        },
      ],
    });
    renderAt("/history/1?tab=changes");
    expect(await screen.findByText("Newly open ports (1)")).toBeInTheDocument();
    expect(screen.getByText("192.168.1.1:8080/tcp")).toBeInTheDocument();
    expect(screen.getByText("ssh · OpenSSH 9.6p1")).toBeInTheDocument();
    expect(screen.getByText("ssh · OpenSSH 9.7p1")).toBeInTheDocument();
    // Removals are unknown (e.g. an older scan without coverage) – explained.
    expect(screen.getByText(/Closed ports and resolved findings cannot be determined/)).toBeInTheDocument();
    expect(commands.scanDiff).toHaveBeenCalledWith(1, null);
  });

  it("explains when there is nothing to compare and allows picking a scan", async () => {
    vi.mocked(commands.scanDiff).mockResolvedValue(EMPTY_DIFF);
    renderAt("/history/2?tab=changes");
    expect(await screen.findByText(/Nothing to compare with/)).toBeInTheDocument();
    const select = await screen.findByLabelText("Compare with scan");
    await screen.findByRole("option", { name: /192\.168\.1\.1 \(Cancelled\)/ });
    await userEvent.selectOptions(select, "1");
    expect(commands.scanDiff).toHaveBeenLastCalledWith(2, 1);
  });

  it("says when nothing changed", async () => {
    vi.mocked(commands.scanDiff).mockResolvedValue({
      ...EMPTY_DIFF,
      base: { ...DISCOVERY.scan, id: 1 },
      removalsKnown: true,
    });
    renderAt("/history/2?tab=changes");
    expect(await screen.findByTestId("no-changes")).toBeInTheDocument();
  });
});

describe("formatDuration", () => {
  it("formats seconds, minutes and hours", () => {
    expect(formatDuration(null)).toBeNull();
    expect(formatDuration(4_400)).toBe("4 s");
    expect(formatDuration(120_000)).toBe("2 min");
    expect(formatDuration(3_725_000)).toBe("1 h 2 min");
  });
});
