import { useCallback, useEffect, useRef, useState } from "react";
import { Channel } from "@tauri-apps/api/core";

import { commands } from "@/lib/bindings";

/** Events of every streaming operation end with "finished" or "failed". */
interface OperationEvent {
  type: string;
}

export interface OperationState<E> {
  events: E[];
  running: boolean;
  /** Error thrown when starting (validation errors from the backend). */
  startError: unknown;
}

/**
 * Run a long backend operation (ping, traceroute) that streams events over a
 * Tauri `Channel`. Handles cancellation and cancels the operation when the
 * component unmounts.
 */
export function useStreamingOperation<E extends OperationEvent, Args extends unknown[]>(
  start: (channel: Channel<E>, ...args: Args) => Promise<number>,
) {
  const [state, setState] = useState<OperationState<E>>({
    events: [],
    running: false,
    startError: null,
  });
  const opId = useRef<number | null>(null);
  // Each run gets a token so late events from a previous run are ignored.
  const runToken = useRef(0);

  const cancel = useCallback(() => {
    if (opId.current !== null) {
      void commands.cancelOperation(opId.current);
    }
  }, []);

  const run = useCallback(
    async (...args: Args) => {
      cancel();
      const token = ++runToken.current;
      opId.current = null;
      setState({ events: [], running: true, startError: null });

      const channel = new Channel<E>();
      channel.onmessage = (event) => {
        if (token !== runToken.current) return;
        const done = event.type === "finished" || event.type === "failed";
        if (done) opId.current = null;
        setState((s) => ({
          ...s,
          events: [...s.events, event],
          running: s.running && !done,
        }));
      };

      try {
        const id = await start(channel, ...args);
        if (token === runToken.current) opId.current = id;
      } catch (err) {
        if (token === runToken.current) {
          setState({ events: [], running: false, startError: err });
        }
      }
    },
    [start, cancel],
  );

  // Stop work when leaving the screen.
  useEffect(() => cancel, [cancel]);

  return { ...state, run, cancel };
}
