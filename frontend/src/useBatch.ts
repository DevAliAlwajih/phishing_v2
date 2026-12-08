import { useCallback, useEffect, useReducer, useRef } from "react";
import { initialState, reducer } from "./reducer";
import type { ServerEvent, ServerEventType } from "./types";

const EVENT_TYPES: ServerEventType[] = [
  "batch_queued",
  "batch_started",
  "file_started",
  "file_result",
  "batch_done",
];

export function useBatch() {
  const [state, dispatch] = useReducer(reducer, initialState);
  const sourceRef = useRef<EventSource | null>(null);

  const close = useCallback(() => {
    sourceRef.current?.close();
    sourceRef.current = null;
  }, []);

  useEffect(() => close, [close]); // close the stream on unmount

  const start = useCallback(
    async (files: File[]) => {
      close();
      dispatch({ type: "upload_started", filenames: files.map((f) => f.name) });

      const form = new FormData();
      files.forEach((f) => form.append("files", f, f.name));

      let eventsUrl: string;
      try {
        const res = await fetch("/api/batches", { method: "POST", body: form });
        if (!res.ok) {
          const body = await res.json().catch(() => ({}));
          const retry = res.headers.get("Retry-After");
          const msg = body.error ?? `upload failed (${res.status})`;
          throw new Error(retry ? `${msg} — try again in ${retry}s` : msg);
        }
        eventsUrl = (await res.json()).eventsUrl;
      } catch (err) {
        dispatch({ type: "upload_failed", error: err instanceof Error ? err.message : "upload failed" });
        return;
      }

      // EventSource reconnects by itself and sends Last-Event-ID, so the
      // server replays anything we missed. We only give up if it is closed.
      const es = new EventSource(eventsUrl);
      sourceRef.current = es;
      let finished = false;
      for (const type of EVENT_TYPES) {
        es.addEventListener(type, (m) => {
          const event = JSON.parse((m as MessageEvent).data) as ServerEvent;
          dispatch({ type: "event", event });
          if (type === "batch_done") {
            finished = true;
            es.close();
          }
        });
      }
      es.onerror = () => {
        if (!finished && es.readyState === EventSource.CLOSED) {
          dispatch({ type: "stream_failed", error: "Lost connection to the server" });
        }
      };
    },
    [close],
  );

  const reset = useCallback(() => {
    close();
    dispatch({ type: "reset" });
  }, [close]);

  return { state, start, reset };
}
