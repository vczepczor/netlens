import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { DiagnosticsPage } from "@/features/diagnostics/DiagnosticsPage";
import i18n from "@/i18n";
import { commands, type DnsAnswer, type PingEvent, type TraceEvent } from "@/lib/bindings";
import { FakeChannel } from "@/test/tauri-mocks";

vi.mock("@tauri-apps/api/core", async () => ({
  Channel: (await import("@/test/tauri-mocks")).FakeChannel,
}));

vi.mock("@/lib/bindings", () => ({
  commands: {
    startPing: vi.fn(),
    startTraceroute: vi.fn(),
    dnsLookup: vi.fn(),
    cancelOperation: vi.fn().mockResolvedValue(true),
  },
}));

function renderPage() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <DiagnosticsPage />
    </QueryClientProvider>,
  );
}

const STATS = {
  sent: 2,
  received: 1,
  lossPercent: 50,
  minMs: 12.3,
  avgMs: 12.3,
  maxMs: 12.3,
  jitterMs: null,
};

describe("DiagnosticsPage", () => {
  beforeEach(async () => {
    vi.clearAllMocks();
    await i18n.changeLanguage("cs");
  });

  it("runs a ping and shows streamed replies and statistics", async () => {
    let channel: FakeChannel<PingEvent> | undefined;
    vi.mocked(commands.startPing).mockImplementation(async (_target, _options, ch) => {
      channel = ch as unknown as FakeChannel<PingEvent>;
      return 7;
    });
    const user = userEvent.setup();
    renderPage();

    await user.type(screen.getByLabelText("Cíl"), "1.1.1.1");
    await user.click(screen.getByRole("button", { name: /Spustit/ }));

    expect(commands.startPing).toHaveBeenCalledWith(
      "1.1.1.1",
      expect.objectContaining({ count: 4, method: { kind: "auto" } }),
      expect.anything(),
    );
    // While running, the button turns into Cancel and calls the backend.
    await user.click(screen.getByRole("button", { name: /Zrušit/ }));
    expect(commands.cancelOperation).toHaveBeenCalledWith(7);

    act(() => {
      channel?.emit({ type: "started", target: "1.1.1.1", address: "1.1.1.1", method: "icmp", port: null });
      channel?.emit({ type: "reply", seq: 1, from: "1.1.1.1", rttMs: 12.3 });
      channel?.emit({ type: "timeout", seq: 2 });
      channel?.emit({ type: "finished", stats: STATS, cancelled: false });
    });

    expect(await screen.findByText("odpověď od 1.1.1.1")).toBeInTheDocument();
    expect(screen.getByText("vypršel časový limit")).toBeInTheDocument();
    const stats = screen.getByTestId("ping-stats");
    expect(within(stats).getByText("50 %")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Spustit/ })).toBeInTheDocument();
  });

  it("shows a translated error when the backend rejects the target", async () => {
    vi.mocked(commands.startPing).mockRejectedValue({
      code: "diag.invalid_target",
      message: "invalid target: 10.0.0.0/8",
    });
    const user = userEvent.setup();
    renderPage();

    await user.type(screen.getByLabelText("Cíl"), "10.0.0.0/8");
    await user.click(screen.getByRole("button", { name: /Spustit/ }));

    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("Neplatný cíl");
    expect(alert).toHaveTextContent("invalid target: 10.0.0.0/8");
  });

  it("renders traceroute hops", async () => {
    let channel: FakeChannel<TraceEvent> | undefined;
    vi.mocked(commands.startTraceroute).mockImplementation(async (_target, _options, ch) => {
      channel = ch as unknown as FakeChannel<TraceEvent>;
      return 3;
    });
    const user = userEvent.setup();
    renderPage();

    await user.click(screen.getByRole("tab", { name: "Traceroute" }));
    await user.type(screen.getByLabelText("Cíl"), "one.one.one.one");
    await user.click(screen.getByRole("button", { name: /Spustit/ }));

    act(() => {
      channel?.emit({ type: "started", target: "one.one.one.one", address: "1.1.1.1", maxHops: 30 });
      channel?.emit({
        type: "hop",
        hop: { ttl: 1, address: "192.168.1.1", hostname: null, rttsMs: [1.5, null, 2], isDestination: false },
      });
      channel?.emit({
        type: "hop",
        hop: { ttl: 2, address: "1.1.1.1", hostname: "one.one.one.one", rttsMs: [10], isDestination: true },
      });
      channel?.emit({ type: "finished", reached: true, cancelled: false });
    });

    const firstHop = (await screen.findByText("192.168.1.1")).closest("tr");
    expect(firstHop).toHaveTextContent("1.5 ms * 2.0 ms");
    expect(screen.getByText("Cíl dosažen.")).toBeInTheDocument();
  });

  it("performs a DNS lookup with the system resolver", async () => {
    const answer: DnsAnswer = {
      queryName: "seznam.cz.",
      recordType: "MX",
      servers: ["192.168.1.1"],
      status: "ok",
      records: [{ name: "seznam.cz.", recordType: "MX", ttl: 300, value: "10 mx1.seznam.cz." }],
      durationMs: 12,
    };
    vi.mocked(commands.dnsLookup).mockResolvedValue(answer);
    const user = userEvent.setup();
    renderPage();

    await user.click(screen.getByRole("tab", { name: "DNS" }));
    await user.type(screen.getByLabelText("Název nebo IP"), "seznam.cz");
    await user.selectOptions(screen.getByLabelText("Typ záznamu"), "MX");
    await user.click(screen.getByRole("button", { name: /Vyhledat/ }));

    expect(commands.dnsLookup).toHaveBeenCalledWith({ name: "seznam.cz", recordType: "MX", server: null });
    expect(await screen.findByText("10 mx1.seznam.cz.")).toBeInTheDocument();
    expect(screen.getByText("Nalezeno")).toBeInTheDocument();
  });
});
