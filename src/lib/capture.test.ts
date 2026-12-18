import { beforeEach, describe, expect, it, vi } from "vitest";

import { commands, type CaptureEvent, type FilterOutcome } from "@/lib/bindings";
import { captureState, finished, info, packets, STARTED, stats, summaries } from "@/test/capture-fixtures";
import type { FakeChannel } from "@/test/tauri-mocks";

vi.mock("@tauri-apps/api/core", async () => ({
  Channel: (await import("@/test/tauri-mocks")).FakeChannel,
}));

vi.mock("@/lib/bindings", () => ({
  commands: {
    captureState: vi.fn(),
    acceptCaptureNotice: vi.fn(),
    startCapture: vi.fn(),
    openCaptureFile: vi.fn(),
    clearCapture: vi.fn(),
    captureSummaries: vi.fn(),
    captureFilter: vi.fn(),
    checkCaptureFilter: vi.fn(),
    cancelOperation: vi.fn(),
  },
}));

const OPTIONS = { device: "eth0", snaplen: 65535, promiscuous: false, filter: null };

type Store = typeof import("@/lib/capture").useCaptureStore;
let store: Store;
let helpers: typeof import("@/lib/capture");
let channel: FakeChannel<CaptureEvent>;

function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((r) => (resolve = r));
  return { promise, resolve };
}

/** Let pending promise callbacks run. */
const settle = () => new Promise((resolve) => setTimeout(resolve, 0));

beforeEach(async () => {
  vi.resetAllMocks();
  // Fresh module: the store keeps run tokens outside of its state.
  vi.resetModules();
  helpers = await import("@/lib/capture");
  store = helpers.useCaptureStore;
  vi.mocked(commands.captureState).mockResolvedValue(captureState());
  vi.mocked(commands.checkCaptureFilter).mockResolvedValue(null);
  vi.mocked(commands.startCapture).mockImplementation(async (_o, ch) => {
    channel = ch as unknown as FakeChannel<CaptureEvent>;
    return 7;
  });
  vi.mocked(commands.openCaptureFile).mockImplementation(async (ch) => {
    channel = ch as unknown as FakeChannel<CaptureEvent>;
    return 8;
  });
});

describe("recording", () => {
  it("collects packets, can be stopped and ends idle", async () => {
    await store.getState().startLive(OPTIONS);
    channel.emit(STARTED);
    channel.emit(packets(2));
    channel.emit(packets(3, 2));
    expect(store.getState()).toMatchObject({ phase: "recording", opId: 7 });
    expect(store.getState().rows.map((r) => r.index)).toEqual([0, 1, 2, 3, 4]);

    store.getState().stop();
    expect(commands.cancelOperation).toHaveBeenCalledWith(7);

    vi.mocked(commands.captureState).mockResolvedValue(captureState({ info: info(5) }));
    channel.emit({ type: "finished", reason: "cancelled", stats: stats(5) });
    await settle();
    expect(store.getState()).toMatchObject({ phase: "idle", opId: null, stopReason: "cancelled" });
    expect(store.getState().info?.packets).toBe(5);
  });

  it("keeps no operation id when the run ended before its id arrived", async () => {
    vi.mocked(commands.openCaptureFile).mockImplementation(async (ch) => {
      const c = ch as unknown as FakeChannel<CaptureEvent>;
      c.emit(STARTED);
      c.emit(packets(1));
      c.emit(finished(1));
      return 8;
    });
    await store.getState().openFile();
    expect(store.getState()).toMatchObject({ phase: "idle", opId: null });
    expect(store.getState().rows).toHaveLength(1);
  });

  it("ignores events of a replaced run", async () => {
    await store.getState().startLive(OPTIONS);
    const old = channel;
    await store.getState().openFile();
    channel.emit(STARTED);
    channel.emit(packets(1));
    old.emit(packets(3, 1));
    old.emit(finished(4));
    expect(store.getState().rows).toHaveLength(1);
    expect(store.getState().phase).toBe("loading");
  });

  it("reports a failed start and a failure while recording", async () => {
    const error = { code: "capture.invalid_filter", message: "syntax error" };
    vi.mocked(commands.startCapture).mockRejectedValueOnce(error);
    await store.getState().startLive(OPTIONS);
    expect(store.getState()).toMatchObject({ phase: "idle", error });

    await store.getState().startLive(OPTIONS);
    expect(store.getState().error).toBeNull();
    channel.emit(STARTED);
    channel.emit(packets(1));
    channel.emit({ type: "failed", error: { code: "capture.io", message: "gone" } as never });
    expect(store.getState()).toMatchObject({ phase: "idle", error: { code: "capture.io" } });
    // What was recorded stays visible.
    expect(store.getState().rows).toHaveLength(1);
  });

  it("clears the packets", async () => {
    await store.getState().openFile();
    channel.emit(STARTED);
    channel.emit(packets(2));
    channel.emit(finished(2));
    store.getState().select(1);
    await store.getState().clear();
    expect(store.getState()).toMatchObject({ rows: [], info: null, selected: null, stats: null });
  });
});

describe("restoring", () => {
  it("loads a kept capture in pages", async () => {
    vi.mocked(commands.captureState).mockResolvedValue(captureState({ info: info(3) }));
    vi.mocked(commands.captureSummaries).mockImplementation(async (from) => summaries(from === 0 ? 2 : 1, from));
    await store.getState().init();
    expect(vi.mocked(commands.captureSummaries).mock.calls.map(([from]) => from)).toEqual([0, 2]);
    expect(store.getState().rows.map((r) => r.index)).toEqual([0, 1, 2]);
    expect(store.getState()).toMatchObject({ ready: true, noticeAccepted: true });
  });

  it("stops a recording left over from before a reload and shows it", async () => {
    vi.mocked(commands.captureState)
      .mockResolvedValueOnce(captureState({ info: info(1, { recording: true, stopReason: null }), opId: 42 }))
      .mockResolvedValue(captureState({ info: info(2, { stopReason: "cancelled" }) }));
    vi.mocked(commands.captureSummaries).mockResolvedValue(summaries(2));
    await store.getState().init();
    expect(commands.cancelOperation).toHaveBeenCalledWith(42);
    expect(store.getState().rows).toHaveLength(2);
    expect(store.getState().stopReason).toBe("cancelled");
  });

  it("does not stop a recording this window has just started", async () => {
    const id = deferred<number>();
    vi.mocked(commands.startCapture).mockReturnValue(id.promise);
    const starting = store.getState().startLive(OPTIONS);
    // The page is opened again before the first event arrives.
    vi.mocked(commands.captureState).mockResolvedValue(
      captureState({ info: info(0, { recording: true, stopReason: null }), opId: 7 }),
    );
    await store.getState().init();
    expect(commands.cancelOperation).not.toHaveBeenCalled();
    id.resolve(7);
    await starting;
    expect(store.getState().opId).toBe(7);
  });

  it("finishes loading a kept capture when the file dialog is cancelled", async () => {
    vi.mocked(commands.captureState).mockResolvedValue(captureState({ info: info(2) }));
    const page = deferred<ReturnType<typeof summaries>>();
    vi.mocked(commands.captureSummaries).mockReturnValueOnce(page.promise).mockResolvedValue(summaries(2));
    vi.mocked(commands.openCaptureFile).mockResolvedValue(null);
    const init = store.getState().init();
    await settle();
    await store.getState().openFile();
    page.resolve(summaries(2));
    await init;
    expect(store.getState()).toMatchObject({ phase: "idle", error: null });
    expect(store.getState().rows).toHaveLength(2);
  });

  it("shows why the state could not be loaded", async () => {
    const error = { code: "internal", message: "x" };
    vi.mocked(commands.captureState).mockRejectedValue(error);
    await store.getState().init();
    expect(store.getState()).toMatchObject({ ready: true, error });
  });
});

describe("display filter", () => {
  const matched = (indices: number[], scanned: number): FilterOutcome => ({ type: "matched", indices, scanned });

  it("continues with packets recorded later", async () => {
    vi.mocked(commands.captureFilter).mockResolvedValueOnce(matched([0], 2)).mockResolvedValueOnce(matched([3], 4));
    await store.getState().startLive(OPTIONS);
    channel.emit(STARTED);
    channel.emit(packets(2));
    expect(await store.getState().applyFilter(" dns ")).toBeNull();
    expect(store.getState().filter).toEqual({ text: "dns", indices: [0], scanned: 2, running: false });

    channel.emit(packets(2, 2));
    await settle();
    expect(commands.captureFilter).toHaveBeenLastCalledWith("dns", 2);
    expect(store.getState().filter).toEqual({ text: "dns", indices: [0, 3], scanned: 4, running: false });
  });

  it("drops the result of an older filter", async () => {
    const slow = deferred<FilterOutcome>();
    vi.mocked(commands.captureFilter).mockImplementation((text) =>
      text === "dns" ? slow.promise : Promise.resolve(matched([1], 2)),
    );
    const first = store.getState().applyFilter("dns");
    await settle();
    const second = store.getState().applyFilter("arp");
    await settle();
    slow.resolve(matched([0], 2));
    await Promise.all([first, second]);
    expect(store.getState().filter).toEqual({ text: "arp", indices: [1], scanned: 2, running: false });
  });

  it("starts over for a new capture without a stuck spinner", async () => {
    const slow = deferred<FilterOutcome>();
    vi.mocked(commands.captureFilter).mockReturnValueOnce(slow.promise).mockResolvedValue(matched([0], 1));
    const applying = store.getState().applyFilter("dns");
    await settle();
    await store.getState().openFile();
    channel.emit(STARTED);
    slow.resolve(matched([5], 9));
    await applying;
    expect(store.getState().filter).toEqual({ text: "dns", indices: [], scanned: 0, running: false });

    channel.emit(packets(1));
    await settle();
    expect(commands.captureFilter).toHaveBeenLastCalledWith("dns", 0);
    expect(store.getState().filter).toMatchObject({ indices: [0], scanned: 1, running: false });
  });

  it("keeps the old filter when the new one is invalid; empty text removes it", async () => {
    vi.mocked(commands.captureFilter).mockResolvedValue(matched([0], 1));
    await store.getState().applyFilter("dns");
    const error = { kind: "singleEquals", position: 9, token: "=" } as const;
    vi.mocked(commands.checkCaptureFilter).mockResolvedValue(error);
    expect(await store.getState().applyFilter("tcp.port = 1")).toEqual(error);
    expect(store.getState().filter.text).toBe("dns");

    expect(await store.getState().applyFilter("  ")).toBeNull();
    expect(store.getState().filter).toMatchObject({ text: "", indices: null });
  });

  it("maps list positions to packets and back", () => {
    const { indexAt, positionOf, visibleCount } = helpers;
    const all = { text: "", indices: null, scanned: 0, running: false };
    const some = { text: "x", indices: [1, 4, 9], scanned: 10, running: false };
    expect([visibleCount(summaries(10), all), visibleCount(summaries(10), some)]).toEqual([10, 3]);
    expect([indexAt(all, 5), indexAt(some, 1), indexAt(some, 3)]).toEqual([5, 4, -1]);
    expect([positionOf(all, 5), positionOf(some, 9), positionOf(some, 5)]).toEqual([5, 2, -1]);
  });
});
