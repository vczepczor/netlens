import { Channel } from "@tauri-apps/api/core";
import { create } from "zustand";

import {
  commands,
  type CaptureEvent,
  type CaptureInfo,
  type CaptureStats,
  type FilterError,
  type LiveOptions,
  type PacketSummary,
  type StopReason,
} from "@/lib/bindings";

/** Rows fetched per call when showing a kept capture again. */
const SUMMARY_PAGE = 10_000;

export type CapturePhase = "idle" | "recording" | "loading";

export interface DisplayFilterState {
  /** Applied filter ("" = show everything). */
  text: string;
  /** Indices of matching packets; `null` = all packets. */
  indices: number[] | null;
  /** Packets checked so far (the next run starts here). */
  scanned: number;
  running: boolean;
}

interface CaptureStore {
  /** `capture_state` was loaded once. */
  ready: boolean;
  noticeAccepted: boolean;
  info: CaptureInfo | null;
  /**
   * Packet-list rows. Appended in place (100 000 rows are too many to copy
   * every 100 ms); `version` changes whenever they do.
   */
  rows: PacketSummary[];
  version: number;
  /** Changes with every new capture (query keys of details, statistics). */
  generation: number;
  phase: CapturePhase;
  opId: number | null;
  stats: CaptureStats | null;
  stopReason: StopReason | null;
  /** Error of the last start / open / recording. */
  error: unknown;
  /** Selected packet (its index, not its position in a filtered list). */
  selected: number | null;
  filter: DisplayFilterState;

  init: () => Promise<void>;
  acceptNotice: () => Promise<void>;
  startLive: (options: LiveOptions) => Promise<void>;
  openFile: () => Promise<void>;
  stop: () => void;
  clear: () => Promise<void>;
  select: (index: number | null) => void;
  /** Apply a display filter; returns the parse error, if any. */
  applyFilter: (text: string) => Promise<FilterError | null>;
  dismissError: () => void;
}

const NO_FILTER: DisplayFilterState = { text: "", indices: null, scanned: 0, running: false };

/** Keep the filter text for a new packet list, but check it from the start. */
function restartFilter(filter: DisplayFilterState): DisplayFilterState {
  return filter.text ? { text: filter.text, indices: [], scanned: 0, running: false } : NO_FILTER;
}

/** Stop a recording whose events this window does not receive. */
async function stopOrphan(opId: number): Promise<CaptureInfo | null> {
  await commands.cancelOperation(opId);
  for (let i = 0; i < 50; i++) {
    const { info } = await commands.captureState();
    if (!info?.recording) return info;
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  return (await commands.captureState()).info;
}

// Events of an older run (a capture replaced meanwhile) are ignored.
let runToken = 0;
// The current run already sent `finished` / `failed`.
let runEnded = true;
// A filter run is in flight; `filterDirty` asks it to continue afterwards.
let filterBusy = false;
let filterDirty = false;

export const useCaptureStore = create<CaptureStore>()((set, get) => {
  /** Continue the display filter over packets not checked yet. */
  async function runFilter() {
    if (filterBusy) {
      filterDirty = true;
      return;
    }
    filterBusy = true;
    try {
      do {
        filterDirty = false;
        const { filter, generation } = get();
        if (!filter.text || filter.indices === null) return;
        set({ filter: { ...filter, running: true } });
        const outcome = await commands.captureFilter(filter.text, filter.scanned);
        const now = get();
        // A new capture or another filter arrived meanwhile.
        if (now.generation !== generation || now.filter.text !== filter.text) continue;
        if (outcome.type === "invalid") {
          set({ filter: NO_FILTER });
          return;
        }
        const indices = now.filter.indices ?? [];
        set({
          filter: {
            text: filter.text,
            indices: outcome.indices.length > 0 ? [...indices, ...outcome.indices] : indices,
            scanned: outcome.scanned,
            running: false,
          },
        });
      } while (filterDirty);
    } catch (err) {
      set({ error: err, filter: { ...get().filter, running: false } });
    } finally {
      filterBusy = false;
    }
  }

  /** Refresh notice state and capture info from the backend. */
  async function refreshInfo() {
    try {
      const state = await commands.captureState();
      set({ info: state.info, noticeAccepted: state.noticeAccepted });
    } catch {
      // Keep what we have; the next action reports real problems.
    }
  }

  /** A channel bound to a new run; resets the list on `started`. */
  function channelFor(kind: "recording" | "loading"): Channel<CaptureEvent> {
    const token = ++runToken;
    runEnded = false;
    const channel = new Channel<CaptureEvent>();
    channel.onmessage = (event) => {
      if (token !== runToken) return;
      switch (event.type) {
        case "started": {
          const { filter, generation } = get();
          set({
            rows: [],
            version: get().version + 1,
            generation: generation + 1,
            phase: kind,
            stats: null,
            stopReason: null,
            error: null,
            selected: null,
            filter: restartFilter(filter),
          });
          break;
        }
        case "packets": {
          const rows = get().rows;
          for (const row of event.packets) rows.push(row);
          set({ version: get().version + 1, stats: event.stats });
          if (get().filter.text) void runFilter();
          break;
        }
        case "finished":
          runEnded = true;
          set({ phase: "idle", opId: null, stats: event.stats, stopReason: event.reason });
          void refreshInfo();
          if (get().filter.text) void runFilter();
          break;
        case "failed":
          runEnded = true;
          set({ phase: "idle", opId: null, error: event.error });
          void refreshInfo();
          break;
      }
    };
    return channel;
  }

  /** Remember the operation id (for Stop) unless the run already ended. */
  function started(id: number, token: number) {
    if (token === runToken && !runEnded) set({ opId: id });
  }

  return {
    ready: false,
    noticeAccepted: false,
    info: null,
    rows: [],
    version: 0,
    generation: 0,
    phase: "idle",
    opId: null,
    stats: null,
    stopReason: null,
    error: null,
    selected: null,
    filter: NO_FILTER,

    init: async () => {
      try {
        const state = await commands.captureState();
        set({ ready: true, noticeAccepted: state.noticeAccepted, info: state.info });
        const { rows, phase } = get();
        let info = state.info;
        // The window was reloaded while recording: the events are lost, so
        // stop and show what was recorded.
        if (phase === "idle" && runEnded && state.opId !== null) {
          const token = runToken;
          info = await stopOrphan(state.opId);
          if (token !== runToken) return;
          set({ info });
        }
        if (!info) {
          if (phase === "idle" && rows.length > 0) {
            set({ rows: [], version: get().version + 1, selected: null, filter: NO_FILTER });
          }
          return;
        }
        // Show a capture the backend kept (e.g. after the window reloaded).
        if (phase === "idle" && rows.length < info.packets) {
          const token = runToken;
          const loaded: PacketSummary[] = [];
          while (loaded.length < info.packets) {
            const page = await commands.captureSummaries(loaded.length, SUMMARY_PAGE);
            if (page.length === 0 || token !== runToken) break;
            loaded.push(...page);
          }
          if (token !== runToken) return;
          const { filter, generation, version } = get();
          set({
            rows: loaded,
            version: version + 1,
            generation: generation + 1,
            stopReason: info.stopReason,
            filter: restartFilter(filter),
          });
          if (filter.text) void runFilter();
        }
      } catch (err) {
        set({ ready: true, error: err });
      }
    },

    acceptNotice: async () => {
      await commands.acceptCaptureNotice();
      set({ noticeAccepted: true });
    },

    startLive: async (options) => {
      set({ error: null });
      const channel = channelFor("recording");
      const token = runToken;
      try {
        started(await commands.startCapture(options, channel), token);
      } catch (err) {
        if (token !== runToken) return;
        runEnded = true;
        set({ error: err, phase: "idle" });
      }
    },

    openFile: async () => {
      set({ error: null });
      const channel = channelFor("loading");
      const token = runToken;
      try {
        const id = await commands.openCaptureFile(channel);
        if (id !== null) {
          started(id, token);
        } else if (token === runToken) {
          // Dialog cancelled: finish showing a kept capture if this call
          // interrupted its loading.
          runEnded = true;
          await get().init();
        }
      } catch (err) {
        if (token !== runToken) return;
        runEnded = true;
        set({ error: err, phase: "idle" });
      }
    },

    stop: () => {
      const { opId } = get();
      if (opId !== null) void commands.cancelOperation(opId);
    },

    clear: async () => {
      try {
        await commands.clearCapture();
      } catch (err) {
        set({ error: err });
        return;
      }
      runToken++;
      const { filter, generation, version } = get();
      set({
        info: null,
        rows: [],
        version: version + 1,
        generation: generation + 1,
        stats: null,
        stopReason: null,
        error: null,
        selected: null,
        filter: restartFilter(filter),
      });
    },

    select: (index) => set({ selected: index }),

    applyFilter: async (text) => {
      const trimmed = text.trim();
      if (!trimmed) {
        set({ filter: NO_FILTER });
        return null;
      }
      const error = await commands.checkCaptureFilter(trimmed);
      if (error) return error;
      set({ filter: { text: trimmed, indices: [], scanned: 0, running: true } });
      await runFilter();
      return null;
    },

    dismissError: () => set({ error: null }),
  };
});

/** Number of rows the list shows (filtered or all). */
export function visibleCount(rows: PacketSummary[], filter: DisplayFilterState): number {
  return filter.indices ? filter.indices.length : rows.length;
}

/** Packet index at list position `position`. */
export function indexAt(filter: DisplayFilterState, position: number): number {
  return filter.indices ? (filter.indices[position] ?? -1) : position;
}

/** List position of packet `index` (-1 when filtered out). */
export function positionOf(filter: DisplayFilterState, index: number): number {
  const indices = filter.indices;
  if (!indices) return index;
  // Indices are ascending: binary search.
  let lo = 0;
  let hi = indices.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    const value = indices[mid];
    if (value === index) return mid;
    if (value < index) lo = mid + 1;
    else hi = mid - 1;
  }
  return -1;
}
