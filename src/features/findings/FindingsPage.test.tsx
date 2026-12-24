import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { FindingsPage } from "@/features/findings/FindingsPage";
import i18n from "@/i18n";
import {
  commands,
  type CveRecord,
  type Finding,
  type SecurityRule,
  type SecuritySummary,
  type VulnDataStatus,
  type VulnRefreshEvent,
} from "@/lib/bindings";
import { FakeChannel } from "@/test/tauri-mocks";

vi.mock("@tauri-apps/api/core", async () => ({
  Channel: (await import("@/test/tauri-mocks")).FakeChannel,
}));
vi.mock("@tauri-apps/plugin-opener", () => ({ openUrl: vi.fn().mockResolvedValue(undefined) }));

vi.mock("@/lib/bindings", () => ({
  commands: {
    listFindings: vi.fn(),
    securitySummary: vi.fn(),
    securityRules: vi.fn(),
    vulnerabilityDataStatus: vi.fn(),
    cveDetails: vi.fn(),
    setFindingStatus: vi.fn().mockResolvedValue(null),
    startVulnerabilityRefresh: vi.fn(),
    lastDiscovery: vi.fn().mockResolvedValue(null),
    cancelOperation: vi.fn().mockResolvedValue(true),
  },
}));

const finding = (id: number, over: Partial<Finding> = {}): Finding => ({
  id,
  ruleId: "telnet-open",
  severity: "high",
  confidence: "low",
  hostIp: "192.168.1.10",
  port: 23,
  protocol: "tcp",
  evidence: [{ key: "port", value: "23/tcp" }],
  cveIds: [],
  kev: false,
  status: "new",
  firstSeenMs: 1_700_000_000_000,
  lastSeenMs: 1_700_000_000_000,
  ...over,
});

const TELNET = finding(1);
const SSH_CVE = finding(2, {
  ruleId: "outdated-software-cve",
  severity: "critical",
  confidence: "medium",
  hostIp: "192.168.1.2",
  port: 22,
  evidence: [
    { key: "product", value: "OpenSSH 8.2p1" },
    { key: "cveCount", value: "2" },
  ],
  cveIds: ["CVE-2023-38408", "CVE-2007-2768"],
  kev: true,
});
const IGNORED = finding(3, { ruleId: "smb-open", severity: "low", port: 445, status: "ignored" });

const rule = (id: string, en: string, cs: string): SecurityRule => ({
  id,
  severity: "high",
  confidence: "high",
  title: { en, cs },
  description: { en: `${en} description`, cs: `${cs} popis` },
  remediation: { en: `Fix ${en}`, cs: `Oprav ${cs}` },
  references: ["https://example.org/doc"],
});

const SUMMARY: SecuritySummary = {
  score: 100,
  level: "critical",
  counts: { critical: 1, high: 1, medium: 0, low: 0, info: 0 },
  open: 2,
  kev: 1,
  ignored: 1,
  resolved: 0,
  hosts: [
    { ip: "192.168.1.2", score: 100, level: "critical", counts: { critical: 1, high: 0, medium: 0, low: 0, info: 0 }, highest: "critical" },
  ],
};

const STATUS: VulnDataStatus = {
  kevEntries: 1808,
  kevVersion: "2026.11.27",
  kevUpdatedMs: 1_700_000_000_000,
  nvdUpdatedMs: 1_700_000_000_000,
  cachedProducts: 1,
  lastError: null,
  lastErrorMs: null,
};

const CVES: CveRecord[] = [
  {
    id: "CVE-2023-38408",
    description: "PKCS#11 issue in ssh-agent",
    cvssScore: 9.8,
    cvssVersion: "3.1",
    severity: "critical",
    published: "2023-07-20",
    references: [],
    kev: true,
    ransomware: false,
  },
];

function renderPage(path = "/findings") {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[path]}>
        <FindingsPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("FindingsPage", () => {
  beforeEach(async () => {
    await i18n.changeLanguage("en");
    vi.mocked(commands.listFindings).mockResolvedValue([SSH_CVE, TELNET, IGNORED]);
    vi.mocked(commands.securitySummary).mockResolvedValue(SUMMARY);
    vi.mocked(commands.securityRules).mockResolvedValue([
      rule("telnet-open", "Telnet is reachable", "Telnet je dostupný"),
      rule("outdated-software-cve", "Software with known vulnerabilities", "Software se zranitelnostmi"),
      rule("smb-open", "SMB is reachable", "SMB je dostupné"),
    ]);
    vi.mocked(commands.vulnerabilityDataStatus).mockResolvedValue(STATUS);
    vi.mocked(commands.cveDetails).mockResolvedValue(CVES);
    vi.mocked(commands.setFindingStatus).mockClear();
  });

  it("shows the risk score and open findings, most severe first", async () => {
    renderPage();
    expect(await screen.findByTestId("risk-score")).toHaveTextContent("100");
    expect(screen.getByText("critical risk")).toBeInTheDocument();
    expect(screen.getByText(/CISA KEV: 1808 entries/)).toBeInTheDocument();

    const rows = await screen.findAllByRole("row", { expanded: false });
    expect(rows).toHaveLength(2); // the ignored finding is hidden by default
    expect(within(rows[0]).getByText("Software with known vulnerabilities")).toBeInTheDocument();
    expect(within(rows[1]).getByText("Telnet is reachable")).toBeInTheDocument();
    expect(screen.queryByText("SMB is reachable")).not.toBeInTheDocument();
  });

  it("filters by status and severity", async () => {
    const user = userEvent.setup();
    renderPage();
    await screen.findByText("Telnet is reachable");

    await user.selectOptions(screen.getByLabelText("Status"), "reviewed");
    expect(await screen.findByText("SMB is reachable")).toBeInTheDocument();

    await user.selectOptions(screen.getByLabelText("Severity"), "critical");
    expect(screen.queryByText("Telnet is reachable")).not.toBeInTheDocument();
    expect(screen.getByText("Software with known vulnerabilities")).toBeInTheDocument();
  });

  it("filters by the device from the URL", async () => {
    renderPage("/findings?host=192.168.1.10");
    expect(await screen.findByText("Telnet is reachable")).toBeInTheDocument();
    expect(screen.queryByText("Software with known vulnerabilities")).not.toBeInTheDocument();
  });

  it("opens a finding with evidence, remediation and CVEs", async () => {
    const user = userEvent.setup();
    renderPage();
    await user.click(await screen.findByText("Software with known vulnerabilities"));

    const detail = await screen.findByTestId("finding-detail-2");
    expect(within(detail).getByText("Fix Software with known vulnerabilities")).toBeInTheDocument();
    expect(within(detail).getByText("OpenSSH 8.2p1")).toBeInTheDocument();
    expect(within(detail).getByText(/Medium confidence/)).toBeInTheDocument();
    const cve = await within(detail).findByTestId("cve-CVE-2023-38408");
    expect(within(cve).getByText("KEV")).toBeInTheDocument();
    expect(within(cve).getByText(/9\.8/)).toBeInTheDocument();
    expect(commands.cveDetails).toHaveBeenCalledWith(["CVE-2023-38408", "CVE-2007-2768"]);
  });

  it("separates client-only CVEs, warns about KEV conditions and shows notes", async () => {
    vi.mocked(commands.listFindings).mockResolvedValue([
      {
        ...SSH_CVE,
        severity: "low",
        confidence: "low",
        kev: false,
        cveIds: ["CVE-2026-123158", "CVE-2023-38408"],
        notes: [{ cs: "Hlavička neodpovídá chování", en: "The banner does not match the behaviour" }],
      },
    ]);
    vi.mocked(commands.cveDetails).mockResolvedValue([
      {
        ...CVES[0],
        id: "CVE-2026-123158",
        description: "sshd in OpenSSH before 10.6p2 on Linux, when musl libc is used without PAM…",
        component: "server",
        attackVector: "network",
        privilegesRequired: "none",
        disputed: false,
        distributionOnly: false,
        environment: "musl",
        conditional: true,
        kev: true,
      },
      { ...CVES[0], component: "client", attackVector: "network", privilegesRequired: "none", disputed: false, distributionOnly: false },
    ]);
    const user = userEvent.setup();
    renderPage();
    await user.click(await screen.findByText("Software with known vulnerabilities"));

    expect(await screen.findByTestId("finding-notes")).toHaveTextContent("The banner does not match the behaviour");
    const relevant = await screen.findByTestId("cves-relevant");
    expect(within(relevant).getByText("CVE-2026-123158")).toBeInTheDocument();
    expect(within(relevant).getByText(/Exploitable only under the conditions/)).toBeInTheDocument();
    expect(within(relevant).getByText("Linux with musl only")).toBeInTheDocument();
    expect(within(relevant).getByText("Unusual configuration")).toBeInTheDocument();
    expect(within(relevant).queryByText("CVE-2023-38408")).not.toBeInTheDocument();

    const client = screen.getByTestId("cves-client");
    expect(client).not.toHaveAttribute("open");
    expect(within(client).getByText(/Client only .*: 1/)).toBeInTheDocument();
    expect(within(client).getByText("CVE-2023-38408")).toBeInTheDocument();
    expect(screen.getByText("Relevant for the server: 1 of 2")).toBeInTheDocument();
    expect(within(relevant).getByText("(v3.1)")).toBeInTheDocument();
  });

  it("lets the user ignore a finding", async () => {
    const user = userEvent.setup();
    renderPage();
    await user.click(await screen.findByText("Telnet is reachable"));
    await user.click(await screen.findByRole("button", { name: /Ignore/ }));
    expect(commands.setFindingStatus).toHaveBeenCalledWith(1, "ignored");
  });

  it("shows the empty state before any scan", async () => {
    vi.mocked(commands.listFindings).mockResolvedValue([]);
    vi.mocked(commands.securitySummary).mockResolvedValue({ ...SUMMARY, score: 0, level: "none", open: 0, kev: 0, ignored: 0, hosts: [], counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 } });
    renderPage();
    expect(await screen.findByText("No findings yet")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Scan ports/ })).toHaveAttribute("href", "/scan");
  });

  it("updates vulnerability data with live progress", async () => {
    let channel: FakeChannel<VulnRefreshEvent> | undefined;
    vi.mocked(commands.startVulnerabilityRefresh).mockImplementation(async (ch) => {
      channel = ch as unknown as FakeChannel<VulnRefreshEvent>;
      return 7;
    });
    const user = userEvent.setup();
    renderPage();
    await user.click(await screen.findByRole("button", { name: /Update now/ }));

    act(() => {
      channel?.emit({ type: "kev", ok: true });
      channel?.emit({ type: "progress", done: 0, total: 2 });
    });
    expect(screen.getByTestId("vuln-progress")).toHaveTextContent("0/2");

    act(() => {
      channel?.emit({ type: "finished", fetched: 2, findings: 1, error: null, cancelled: false });
    });
    expect(await screen.findByText(/Products queried online: 2/)).toBeInTheDocument();
  });

  it("explains an offline update failure", async () => {
    vi.mocked(commands.vulnerabilityDataStatus).mockResolvedValue({ ...STATUS, lastError: "network" });
    renderPage();
    expect(await screen.findByText(/Cached data is used/)).toBeInTheDocument();
  });
});
