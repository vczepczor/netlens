import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { ScanPage } from "@/features/scan/ScanPage";
import i18n from "@/i18n";
import { commands, type PortScanEvent, type PortService } from "@/lib/bindings";
import { FakeChannel } from "@/test/tauri-mocks";

vi.mock("@tauri-apps/api/core", async () => ({
  Channel: (await import("@/test/tauri-mocks")).FakeChannel,
}));

vi.mock("@/lib/bindings", async () => ({
  commands: {
    suggestedTargets: vi.fn(),
    lastDiscovery: vi.fn(),
    lastPortScan: vi.fn(),
    startPortScan: vi.fn(),
    cancelOperation: vi.fn().mockResolvedValue(true),
    getAppInfo: vi.fn(),
  },
  UDP_FACT_KEYS: (await vi.importActual<typeof import("@/lib/bindings")>("@/lib/bindings")).UDP_FACT_KEYS,
}));

const service = (ip: string, port: number, over: Partial<PortService> = {}): PortService => ({
  ip,
  port,
  protocol: "tcp",
  rttMs: 1.2,
  service: { name: "ssh", product: null, version: null, confidence: "low", rule: null },
  banner: null,
  http: null,
  tls: null,
  firstSeenMs: 1_700_000_000_000,
  lastSeenMs: 1_700_000_000_000,
  ...over,
});

const ROUTER_SSH = service("192.168.1.1", 22, {
  service: { name: "ssh", product: "OpenSSH", version: "6.6.0", confidence: "high", rule: "openssh" },
  banner: "SSH-2.0-OpenSSH_6.6.0",
});
const ROUTER_HTTPS = service("192.168.1.1", 443, {
  service: { name: "https", product: null, version: null, confidence: "medium", rule: null },
  http: { status: 200, server: null, title: "Opening..." },
  tls: {
    version: "TLS 1.2",
    cipherSuite: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    chainLength: 1,
    trustProblem: "unknownIssuer",
    certificate: {
      subject: "CN=tplinkwifi.net",
      commonName: "tplinkwifi.net",
      issuer: "CN=tplinkwifi.net",
      subjectAltNames: ["tplinkwifi.net"],
      notBeforeMs: 1_700_000_000_000,
      notAfterMs: 1_900_000_000_000,
      daysLeft: 1493,
      expired: false,
      selfSigned: true,
      signatureAlgorithm: "sha256WithRSAEncryption",
      publicKey: "RSA 2048",
      serial: "01",
      sha256Fingerprint: "AA:BB",
    },
  },
});

function renderPage(path = "/scan") {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[path]}>
        <ScanPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("ScanPage", () => {
  beforeEach(async () => {
    vi.clearAllMocks();
    await i18n.changeLanguage("cs");
    vi.mocked(commands.getAppInfo).mockResolvedValue({ version: "0.1.0", os: "windows", privilegeMode: "standard" });
    vi.mocked(commands.suggestedTargets).mockResolvedValue([
      { cidr: "192.168.1.0/24", interface: "Ethernet", address: "192.168.1.10", isDefault: true, isLocal: true },
    ]);
    vi.mocked(commands.lastDiscovery).mockResolvedValue({
      scan: { id: 1, kind: "discovery", target: "192.168.1.0/24", status: "completed", startedMs: 1, finishedMs: 2 },
      hosts: [
        {
          ip: "192.168.1.1",
          mac: null,
          vendor: null,
          randomMac: false,
          displayName: "Archer C80",
          names: [],
          sources: ["arp"],
          services: [],
          latencyMs: null,
          firstSeenMs: 1,
          lastSeenMs: 1,
        },
      ],
    });
    vi.mocked(commands.lastPortScan).mockResolvedValue({
      scan: { id: 3, kind: "ports", target: "192.168.1.0/24", status: "completed", startedMs: 1_700_000_000_000, finishedMs: 1 },
      services: [ROUTER_SSH, ROUTER_HTTPS],
    });
  });

  it("shows the last scan grouped by host with TLS details", async () => {
    const user = userEvent.setup();
    renderPage();

    const host = await screen.findByTestId("host-192.168.1.1");
    expect(within(host).getByText("Archer C80")).toBeInTheDocument();
    expect(within(host).getByText("OpenSSH 6.6.0")).toBeInTheDocument();
    expect(within(host).getByText("vysoká")).toBeInTheDocument();
    expect(within(host).getByText("self-signed")).toBeInTheDocument();

    await user.click(within(host).getByText("443/tcp"));
    const detail = await screen.findByTestId("service-192.168.1.1-443-tcp");
    expect(detail).toHaveTextContent("tplinkwifi.net");
    expect(detail).toHaveTextContent("Neznámý vydavatel");
    expect(detail).toHaveTextContent("Opening...");
  });

  it("starts a custom scan for the target from the URL and streams ports", async () => {
    let channel: FakeChannel<PortScanEvent> | undefined;
    vi.mocked(commands.startPortScan).mockImplementation(async (_t, _o, _c, ch) => {
      channel = ch as unknown as FakeChannel<PortScanEvent>;
      return 4;
    });
    const user = userEvent.setup();
    renderPage("/scan?target=192.168.1.20");

    expect(await screen.findByLabelText("Cíl")).toHaveValue("192.168.1.20");
    await user.selectOptions(screen.getByLabelText("Porty"), "custom");
    await user.type(screen.getByLabelText("Vlastní porty"), "22,8000-8010");
    await user.click(screen.getByRole("button", { name: /Spustit sken/ }));

    expect(commands.startPortScan).toHaveBeenCalledWith(
      "192.168.1.20",
      expect.objectContaining({
        profile: { kind: "custom", ports: "22,8000-8010" },
        knownHostsOnly: true,
        technique: "connect",
      }),
      false,
      expect.anything(),
    );

    act(() => {
      channel?.emit({ type: "started", scanId: 5, target: "192.168.1.20", hosts: 1, ports: 12 });
      channel?.emit({ type: "progress", phase: "connect", done: 6, total: 12 });
      channel?.emit({ type: "port", service: service("192.168.1.20", 22) });
    });
    expect(await screen.findByTestId("host-192.168.1.20")).toBeInTheDocument();
    expect(screen.getByTestId("portscan-progress")).toHaveTextContent("6 / 12");

    await user.click(screen.getByRole("button", { name: /Zrušit/ }));
    expect(commands.cancelOperation).toHaveBeenCalledWith(4);
  });

  it("offers the SYN scan only in extended mode and reports connect fallbacks", async () => {
    let channel: FakeChannel<PortScanEvent> | undefined;
    vi.mocked(commands.startPortScan).mockImplementation(async (_t, _o, _c, ch) => {
      channel = ch as unknown as FakeChannel<PortScanEvent>;
      return 8;
    });
    const user = userEvent.setup();
    const { unmount } = renderPage("/scan?target=192.168.1.0/24");
    expect(await screen.findByRole("checkbox", { name: /SYN scan/ })).toBeDisabled();
    expect(screen.getByRole("link", { name: "Jak zapnout rozšířený režim" })).toBeInTheDocument();
    unmount();

    vi.mocked(commands.getAppInfo).mockResolvedValue({ version: "0.1.0", os: "windows", privilegeMode: "extended" });
    renderPage("/scan?target=192.168.1.0/24");
    const syn = await screen.findByRole("checkbox", { name: /SYN scan/ });
    await vi.waitFor(() => expect(syn).toBeEnabled());
    await user.click(syn);
    expect(screen.getByText(/posílá jen první paket TCP spojení/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Spustit sken/ }));
    expect(commands.startPortScan).toHaveBeenCalledWith(
      "192.168.1.0/24",
      expect.objectContaining({ technique: "syn" }),
      false,
      expect.anything(),
    );
    act(() => {
      channel?.emit({ type: "started", scanId: 9, target: "192.168.1.0/24", hosts: 3, ports: 150 });
      channel?.emit({ type: "techniqueFallback", hosts: 1 });
    });
    expect(await screen.findByText(/místo SYN .*: 1/)).toBeInTheDocument();
  });

  it("shows the STARTTLS offer and the anonymous FTP result", async () => {
    let channel: FakeChannel<PortScanEvent> | undefined;
    vi.mocked(commands.startPortScan).mockImplementation(async (_t, _o, _c, ch) => {
      channel = ch as unknown as FakeChannel<PortScanEvent>;
      return 13;
    });
    const user = userEvent.setup();
    renderPage("/scan?target=192.168.1.5");
    await user.click(await screen.findByRole("button", { name: /Spustit sken/ }));
    act(() => {
      channel?.emit({ type: "started", scanId: 14, target: "192.168.1.5", hosts: 1, ports: 150 });
      channel?.emit({
        type: "port",
        service: service("192.168.1.5", 143, { starttls: { protocol: "imap", offered: true, plainLogin: true } }),
      });
      channel?.emit({
        type: "port",
        service: service("192.168.1.5", 21, {
          starttls: { protocol: "ftp", offered: false, plainLogin: null },
          ftp: { anonymous: true },
        }),
      });
    });
    const host = await screen.findByTestId("host-192.168.1.5");
    await user.click(within(host).getByText("143/tcp"));
    const imap = await screen.findByTestId("service-192.168.1.5-143-tcp");
    expect(within(imap).getByTestId("starttls-detail")).toHaveTextContent("STARTTLSServer ho nabízí.");
    expect(imap).toHaveTextContent("Server nabízí přihlášení čitelným heslem i bez šifrování.");
    expect(imap).not.toHaveTextContent("Anonymní přihlášení");

    await user.click(within(host).getByText("21/tcp"));
    const ftp = await screen.findByTestId("service-192.168.1.5-21-tcp");
    expect(within(ftp).getByTestId("starttls-detail")).toHaveTextContent("AUTH TLSServer ho nenabízí.");
    expect(ftp).not.toHaveTextContent("Heslo bez šifrování");
    expect(ftp).toHaveTextContent("Anonymní přihlášení: Povoleno");
  });

  it("asks UDP services on request and shows what they told", async () => {
    let channel: FakeChannel<PortScanEvent> | undefined;
    vi.mocked(commands.startPortScan).mockImplementation(async (_t, _o, _c, ch) => {
      channel = ch as unknown as FakeChannel<PortScanEvent>;
      return 11;
    });
    const user = userEvent.setup();
    renderPage("/scan?target=192.168.1.1");
    const udp = await screen.findByRole("checkbox", { name: /UDP služby/ });
    expect(udp).not.toBeChecked();
    expect(screen.queryByTestId("udp-hint")).not.toBeInTheDocument();
    await user.click(udp);
    expect(screen.getByTestId("udp-hint")).toHaveTextContent("ticho nic nedokazuje");
    await user.click(screen.getByRole("button", { name: /Spustit sken/ }));
    expect(commands.startPortScan).toHaveBeenCalledWith(
      "192.168.1.1",
      expect.objectContaining({ udp: true }),
      false,
      expect.anything(),
    );

    act(() => {
      channel?.emit({ type: "started", scanId: 12, target: "192.168.1.1", hosts: 1, ports: 150 });
      channel?.emit({ type: "port", service: service("192.168.1.1", 53, { service: { name: "dns", product: null, version: null, confidence: "medium", rule: null } }) });
      channel?.emit({ type: "progress", phase: "udp", done: 3, total: 12 });
      channel?.emit({
        type: "port",
        service: service("192.168.1.1", 53, {
          protocol: "udp",
          service: { name: "dns", product: "dnsmasq", version: "2.89", confidence: "high", rule: "udp-dns" },
          udp: {
            facts: [
              { key: "dns.recursion", value: "yes" },
              { key: "dns.version", value: "dnsmasq-2.89" },
              { key: "future.key", value: "kept" },
            ],
            dnsRecursion: true,
          },
        }),
      });
    });
    expect(screen.getByTestId("portscan-progress")).toHaveTextContent("Dotazuji UDP služby");
    // The same port number over TCP and UDP is two rows.
    const host = await screen.findByTestId("host-192.168.1.1");
    expect(within(host).getByText("53/tcp")).toBeInTheDocument();
    await user.click(within(host).getByText("53/udp"));
    const detail = await screen.findByTestId("service-192.168.1.1-53-udp");
    expect(within(detail).getByTestId("udp-detail")).toHaveTextContent("Vyřizuje dotazy na cizí doményano");
    expect(detail).toHaveTextContent("Verze DNS serverudnsmasq-2.89");
    expect(detail).toHaveTextContent("future.keykept");
    expect(screen.queryByTestId("service-192.168.1.1-53-tcp")).not.toBeInTheDocument();
  });
});
