import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";

import { CapturePage } from "@/features/capture/CapturePage";
import i18n from "@/i18n";
import { commands, type CaptureEvent, type PrivilegeStatus } from "@/lib/bindings";
import { useCaptureStore } from "@/lib/capture";
import { captureState, detail, finished, info, INTERFACES, packets, STARTED, stats } from "@/test/capture-fixtures";
import type { FakeChannel } from "@/test/tauri-mocks";

vi.mock("@tauri-apps/api/core", async () => ({
  Channel: (await import("@/test/tauri-mocks")).FakeChannel,
}));

vi.mock("@/lib/bindings", () => ({
  commands: {
    getPrivilegeStatus: vi.fn(),
    captureState: vi.fn(),
    acceptCaptureNotice: vi.fn(),
    captureInterfaces: vi.fn(),
    startCapture: vi.fn(),
    openCaptureFile: vi.fn(),
    exportCapture: vi.fn(),
    clearCapture: vi.fn(),
    captureSummaries: vi.fn(),
    capturePacketDetail: vi.fn(),
    captureFilter: vi.fn(),
    checkCaptureFilter: vi.fn(),
    captureStatistics: vi.fn(),
    cancelOperation: vi.fn(),
  },
}));

const EXTENDED: PrivilegeStatus = {
  mode: "extended",
  elevated: true,
  capture: { state: "available", library: "Npcap", interface: "wlan0" },
  canRestartElevated: false,
  os: "windows",
  executable: null,
};
const STANDARD: PrivilegeStatus = {
  ...EXTENDED,
  mode: "standard",
  elevated: false,
  capture: { state: "libraryMissing", detail: "wpcap.dll not found" },
};

const initialState = useCaptureStore.getState();
let channel: FakeChannel<CaptureEvent>;

function renderPage() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter>
        <CapturePage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

/** Open the page and a "file" with `count` packets. */
async function openSample(count: number) {
  const user = userEvent.setup();
  renderPage();
  await user.click(await screen.findByRole("button", { name: "Otevřít soubor" }));
  vi.mocked(commands.captureState).mockResolvedValue(captureState({ info: info(count) }));
  act(() => {
    channel.emit(STARTED);
    channel.emit(packets(count));
    channel.emit(finished(count));
  });
  await screen.findByText(/Soubor sample\.pcapng/);
  return user;
}

/** Like `getBy…`: a missing element fails the test instead of a silent null. */
function must(container: HTMLElement, selector: string): HTMLElement {
  const el = container.querySelector<HTMLElement>(selector);
  if (!el) throw new Error(`no element ${selector}`);
  return el;
}
const rowSelector = (index: number) => `[data-index="${index}"]`;
const nodeSelector = (id: string) => `[data-node="${id}"]`;
const row = (index: number) => must(screen.getByRole("grid"), rowSelector(index));
const node = (id: string) => must(screen.getByTestId("packet-tree"), nodeSelector(id));
const byte = (offset: number) => must(screen.getByTestId("hex-view"), `[data-offset="${offset}"]`);
/** Offsets of the highlighted bytes. */
const highlighted = () =>
  [...screen.getByTestId("hex-view").querySelectorAll<HTMLElement>("[data-offset]")]
    .filter((el) => el.className.includes("bg-primary/25"))
    .map((el) => Number(el.dataset.offset));

// jsdom has no layout: give the virtualized lists a size.
const sizes = { clientHeight: 400, clientWidth: 1000 };
beforeAll(() => {
  for (const [key, value] of Object.entries(sizes)) {
    Object.defineProperty(HTMLElement.prototype, key, { configurable: true, get: () => value });
  }
});
afterAll(() => {
  // Uncovers the originals on `Element.prototype`.
  for (const key of Object.keys(sizes)) Reflect.deleteProperty(HTMLElement.prototype, key);
});

beforeEach(async () => {
  vi.resetAllMocks();
  useCaptureStore.setState({ ...initialState, rows: [] }, true);
  await i18n.changeLanguage("cs");
  vi.mocked(commands.captureState).mockResolvedValue(captureState());
  vi.mocked(commands.getPrivilegeStatus).mockResolvedValue(STANDARD);
  vi.mocked(commands.captureInterfaces).mockResolvedValue(INTERFACES);
  vi.mocked(commands.checkCaptureFilter).mockResolvedValue(null);
  vi.mocked(commands.capturePacketDetail).mockImplementation(async (index) => detail(index));
  vi.mocked(commands.openCaptureFile).mockImplementation(async (ch) => {
    channel = ch as unknown as FakeChannel<CaptureEvent>;
    return 1;
  });
  vi.mocked(commands.startCapture).mockImplementation(async (_o, ch) => {
    channel = ch as unknown as FakeChannel<CaptureEvent>;
    return 2;
  });
});

describe("capture notice", () => {
  it("hides everything until the user confirms", async () => {
    vi.mocked(commands.captureState).mockResolvedValue(captureState({ noticeAccepted: false }));
    const user = userEvent.setup();
    renderPage();
    const go = await screen.findByRole("button", { name: "Pokračovat" });
    expect(go).toBeDisabled();
    expect(screen.queryByRole("button", { name: "Otevřít soubor" })).not.toBeInTheDocument();

    await user.click(screen.getByLabelText("Rozumím a budu zachytávat jen tam, kde smím."));
    await user.click(go);
    expect(commands.acceptCaptureNotice).toHaveBeenCalledOnce();
    expect(await screen.findByRole("button", { name: "Otevřít soubor" })).toBeInTheDocument();
  });

  it("stays when the backend could not store the confirmation", async () => {
    vi.mocked(commands.captureState).mockResolvedValue(captureState({ noticeAccepted: false }));
    vi.mocked(commands.acceptCaptureNotice).mockRejectedValue({ code: "capture.busy", message: "x" });
    const user = userEvent.setup();
    renderPage();
    await user.click(await screen.findByLabelText("Rozumím a budu zachytávat jen tam, kde smím."));
    await user.click(screen.getByRole("button", { name: "Pokračovat" }));
    expect(await screen.findByText("Právě probíhá záznam. Nejdřív ho zastav.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Pokračovat" })).toBeInTheDocument();
  });
});

describe("capture toolbar", () => {
  it("explains missing extended mode but still opens files", async () => {
    renderPage();
    expect(await screen.findByText(/Živé zachytávání vyžaduje rozšířený režim/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Jak ho zapnout" })).toHaveAttribute(
      "href",
      expect.stringContaining("/settings#"),
    );
    expect(screen.queryByRole("button", { name: "Spustit" })).not.toBeInTheDocument();
    expect(commands.captureInterfaces).not.toHaveBeenCalled();
    expect(screen.getByRole("button", { name: "Otevřít soubor" })).toBeEnabled();
    expect(screen.getByRole("button", { name: "Exportovat pcapng" })).toBeDisabled();
  });

  it("records on the default interface, promiscuous only on request", async () => {
    vi.mocked(commands.getPrivilegeStatus).mockResolvedValue(EXTENDED);
    const user = userEvent.setup();
    renderPage();
    await screen.findByRole("option", { name: "Wi-Fi (192.168.1.20)" });
    expect(screen.getByLabelText("Rozhraní")).toHaveValue("wlan0");
    const promiscuous = screen.getByLabelText("Promiskuitní režim");
    expect(promiscuous).not.toBeChecked();
    await user.type(screen.getByLabelText("Záchytný filtr (BPF)"), " port 53 ");
    await user.click(screen.getByRole("button", { name: "Spustit" }));
    expect(commands.startCapture).toHaveBeenLastCalledWith(
      { device: "wlan0", snaplen: 65535, promiscuous: false, monitor: false, filter: "port 53" },
      expect.anything(),
    );

    act(() => {
      channel.emit(STARTED);
      channel.emit({ type: "packets", packets: [], stats: stats(0, { dropped: 2, elapsed: 65 }) });
    });
    expect(screen.getByText("Nahrává se")).toBeInTheDocument();
    expect(screen.getByText("1:05")).toBeInTheDocument();
    expect(screen.getByText("2 pakety zahozeny")).toBeInTheDocument();
    expect(screen.getByText("Čekám na pakety…")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Otevřít soubor" })).toBeDisabled();

    await user.click(screen.getByRole("button", { name: "Zastavit" }));
    expect(commands.cancelOperation).toHaveBeenCalledWith(2);
    vi.mocked(commands.captureState).mockResolvedValue(captureState({ info: info(0) }));
    act(() => channel.emit({ type: "finished", reason: "packetLimit", stats: stats(0) }));
    expect(await screen.findByText(/dosažen limit 100 000 paketů/)).toBeInTheDocument();

    await user.click(promiscuous);
    expect(screen.getByText(/přijímá i rámce určené jiným zařízením/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Spustit" }));
    expect(commands.startCapture).toHaveBeenLastCalledWith(
      expect.objectContaining({ promiscuous: true }),
      expect.anything(),
    );
  });

  it("offers monitor mode only on adapters that support it", async () => {
    vi.mocked(commands.getPrivilegeStatus).mockResolvedValue(EXTENDED);
    const user = userEvent.setup();
    renderPage();
    await screen.findByRole("option", { name: "Wi-Fi (192.168.1.20)" });
    expect(screen.queryByLabelText("Monitor mód (Wi-Fi)")).not.toBeInTheDocument();

    await user.selectOptions(screen.getByLabelText("Rozhraní"), "wlan1");
    const monitor = screen.getByLabelText("Monitor mód (Wi-Fi)");
    expect(monitor).not.toBeChecked();
    expect(screen.queryByTestId("capture-monitor-warning")).not.toBeInTheDocument();
    await user.click(monitor);
    expect(screen.getByTestId("capture-monitor-warning")).toHaveTextContent(/odpojí od Wi-Fi sítě/);
    await user.click(screen.getByRole("button", { name: "Spustit" }));
    expect(commands.startCapture).toHaveBeenLastCalledWith(
      expect.objectContaining({ device: "wlan1", monitor: true }),
      expect.anything(),
    );

    // Switching to an adapter without monitor mode drops the choice.
    act(() => channel.emit({ type: "finished", reason: "cancelled", stats: stats(0) }));
    await user.selectOptions(screen.getByLabelText("Rozhraní"), "eth1");
    expect(screen.queryByLabelText("Monitor mód (Wi-Fi)")).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Spustit" }));
    expect(commands.startCapture).toHaveBeenLastCalledWith(
      expect.objectContaining({ device: "eth1", monitor: false }),
      expect.anything(),
    );
  });

  it("exports, clears and shows a translated error", async () => {
    const user = await openSample(2);
    vi.mocked(commands.exportCapture).mockResolvedValue({ fileName: "out.pcapng", packets: 2 } as never);
    await user.click(screen.getByRole("button", { name: "Exportovat pcapng" }));
    expect(await screen.findByText("Uloženo out.pcapng (2 pakety).")).toBeInTheDocument();

    vi.mocked(commands.openCaptureFile).mockRejectedValueOnce({ code: "capture.invalid_file", message: "bad" });
    await user.click(screen.getByRole("button", { name: "Otevřít soubor" }));
    expect(await screen.findByText(/Nejde o soubor pcap/)).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Vymazat" }));
    expect(await screen.findByText("Žádné pakety.")).toBeInTheDocument();
  });
});

describe("packet list", () => {
  it("renders only the visible part and follows the keyboard", async () => {
    const user = await openSample(1000);
    const grid = screen.getByRole("grid", { name: "Pakety" });
    expect(grid).toHaveAttribute("aria-rowcount", "1000");
    const rendered = grid.querySelectorAll("[data-index]").length;
    expect(rendered).toBeGreaterThan(10);
    expect(rendered).toBeLessThan(100);

    await user.click(row(3));
    expect(row(3)).toHaveAttribute("aria-selected", "true");
    await user.keyboard("{ArrowDown}{ArrowDown}{ArrowUp}");
    expect(useCaptureStore.getState().selected).toBe(4);
    await user.keyboard("{End}{ArrowDown}");
    expect(useCaptureStore.getState().selected).toBe(999);
    await user.keyboard("{Home}{ArrowUp}");
    expect(useCaptureStore.getState().selected).toBe(0);
    await waitFor(() => expect(commands.capturePacketDetail).toHaveBeenLastCalledWith(0));
  });

  it("moves only between packets that match the filter", async () => {
    vi.mocked(commands.captureFilter).mockResolvedValue({ type: "matched", indices: [1, 4], scanned: 6 });
    const user = await openSample(6);
    await user.type(screen.getByLabelText("Zobrazovací filtr"), "dns{Enter}");
    await waitFor(() => expect(screen.getByTestId("capture-shown")).toHaveTextContent("Zobrazeno 2 z 6"));
    expect(document.querySelector(rowSelector(0))).toBeNull();
    await user.click(row(1));
    await user.keyboard("{ArrowDown}");
    expect(useCaptureStore.getState().selected).toBe(4);

    await user.click(screen.getByRole("button", { name: "Zrušit filtr" }));
    expect(screen.getByTestId("capture-shown")).toHaveTextContent("6 paketů");
    expect(row(0)).toBeInTheDocument();
  });
});

describe("display filter bar", () => {
  it("marks a wrong filter while typing and does not apply it", async () => {
    vi.mocked(commands.checkCaptureFilter).mockResolvedValue({ kind: "singleEquals", position: 9, token: "=" });
    const user = await openSample(2);
    const input = screen.getByLabelText("Zobrazovací filtr");
    await user.type(input, "tcp.port = 1");
    expect(await screen.findByRole("alert")).toHaveTextContent("Pro porovnání použij „==“, ne „=“ (znak 10).");
    expect(input).toHaveAttribute("aria-invalid", "true");
    expect(screen.getByRole("button", { name: "Použít" })).toBeDisabled();
    await user.type(input, "{Enter}");
    expect(commands.captureFilter).not.toHaveBeenCalled();

    vi.mocked(commands.checkCaptureFilter).mockResolvedValue(null);
    await user.clear(input);
    await user.type(input, "arp");
    await waitFor(() => expect(input).toHaveClass("border-emerald-500"));
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("says when nothing matches", async () => {
    vi.mocked(commands.captureFilter).mockResolvedValue({ type: "matched", indices: [], scanned: 2 });
    const user = await openSample(2);
    await user.click(screen.getByRole("button", { name: "not arp" }));
    expect(await screen.findByText("Filtru neodpovídá žádný paket.")).toBeInTheDocument();
    expect(commands.captureFilter).toHaveBeenCalledWith("not arp", 0);
  });
});

describe("packet detail", () => {
  it("highlights the bytes of a field and finds the field of a byte", async () => {
    const user = await openSample(2);
    expect(screen.getByText("Vyber paket – uvidíš jeho vrstvy a bajty.")).toBeInTheDocument();
    await user.click(row(1));
    await screen.findByTestId("packet-tree");
    // The innermost layer is open, the outer one closed.
    expect(node("1/0")).toBeInTheDocument();
    expect(document.querySelector(nodeSelector("0/0"))).toBeNull();
    expect(within(node("1")).getByText("poškozený")).toBeInTheDocument();
    expect(highlighted()).toEqual([]);
    expect(byte(0)).toHaveTextContent("30");

    await user.click(node("1/0"));
    expect(highlighted()).toEqual([22]);

    // Byte → field: opens the closed layer, also for a nested field.
    await user.click(byte(7));
    expect(node("0/1")).toHaveClass("bg-primary");
    expect(highlighted()).toEqual([6, 7, 8, 9, 10, 11]);
    await user.click(byte(20));
    expect(node("1/1/0")).toHaveClass("bg-primary");

    await user.click(within(node("0")).getByRole("button", { name: "Sbalit" }));
    expect(document.querySelector(nodeSelector("0/1"))).toBeNull();
    expect(within(node("0")).getByRole("button", { name: "Rozbalit" })).toBeInTheDocument();
  });

  it("translates field names in Czech and keeps them in English", async () => {
    const user = await openSample(1);
    await user.click(row(0));
    await screen.findByTestId("packet-tree");
    expect(node("1/0")).toHaveTextContent("Doba života (TTL): 64");
    await act(() => i18n.changeLanguage("en"));
    expect(node("1/0")).toHaveTextContent("Time to live: 64");
  });
});

describe("statistics", () => {
  it("shows the protocol hierarchy and conversations by kind", async () => {
    const conversation = { packetsAToB: 2, packetsBToA: 1, bytesBToA: 100, start: 0, duration: 1 };
    vi.mocked(commands.captureStatistics).mockResolvedValue({
      protocols: {
        protocol: "frame",
        packets: 4,
        bytes: 2000,
        children: [{ protocol: "eth", packets: 1, bytes: 500, children: [] }],
      },
      conversations: [
        { kind: "ip", a: "10.0.0.1", b: "10.0.0.2", bytesAToB: 100, ...conversation },
        { kind: "ip", a: "10.0.0.3", b: "10.0.0.4", bytesAToB: 9000, ...conversation },
        { kind: "tcp", a: "10.0.0.1:1000", b: "10.0.0.2:443", bytesAToB: 5, ...conversation },
      ],
      io: { interval: 1, points: [{ time: 0, packets: 4 }] },
      duration: 1,
    } as never);
    const user = await openSample(4);
    await user.click(screen.getByRole("tab", { name: "Statistiky" }));
    expect((await screen.findByText("eth")).closest("tr")).toHaveTextContent("25.0");
    // Busiest first.
    const ips = screen.getAllByText(/^10\.0\.0\.[13]$/).map((el) => el.textContent);
    expect(ips).toEqual(["10.0.0.3", "10.0.0.1"]);

    await user.selectOptions(screen.getByLabelText("Typ konverzace"), "tcp");
    expect(screen.getByText("10.0.0.2:443")).toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText("Typ konverzace"), "udp");
    expect(screen.getByText("Žádné konverzace tohoto typu.")).toBeInTheDocument();
  });
});
