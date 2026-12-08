import { useState } from "react";
import { Dropzone } from "./Dropzone";
import { pickFiles } from "./limits";
import { Results } from "./Results";
import { useBatch } from "./useBatch";

export default function App() {
  const { state, start, reset } = useBatch();
  const [files, setFiles] = useState<File[]>([]);
  const [notes, setNotes] = useState<string[]>([]);

  const busy = state.phase === "uploading" || state.phase === "streaming";
  const showResults = state.phase !== "idle";

  const onFiles = (incoming: File[]) => {
    const { accepted, rejected } = pickFiles(files, incoming);
    setFiles((f) => [...f, ...accepted]);
    setNotes(rejected.map((r) => `${r.name}: ${r.reason}`));
  };

  const run = () => {
    setNotes([]);
    start(files);
  };

  const newBatch = () => {
    reset();
    setFiles([]);
    setNotes([]);
  };

  const finished = state.rows.filter((r) => r.status === "done" || r.status === "error").length;
  const tally = (label: string) => state.rows.filter((r) => r.verdict?.label === label).length;

  return (
    <main className="wrap">
      <header>
        <h1>Phishing Batch Checker</h1>
        <p className="muted">
          Upload raw .eml files. Verdicts appear as each file finishes. Files are analysed, never opened or rendered.
        </p>
      </header>

      {!showResults && (
        <>
          <Dropzone disabled={false} count={files.length} onFiles={onFiles} />
          {notes.length > 0 && (
            <ul className="notes" role="alert">
              {notes.map((n, i) => (
                <li key={i}>{n}</li>
              ))}
            </ul>
          )}
          {files.length > 0 && (
            <>
              <ul className="picked">
                {files.map((f, i) => (
                  <li key={`${f.name}-${i}`}>
                    <span className="fname">{f.name}</span>
                    <button
                      type="button"
                      className="link"
                      aria-label={`Remove ${f.name}`}
                      onClick={() => setFiles(files.filter((_, j) => j !== i))}
                    >
                      remove
                    </button>
                  </li>
                ))}
              </ul>
              <button type="button" className="primary" onClick={run}>
                Analyze {files.length} file{files.length === 1 ? "" : "s"}
              </button>
            </>
          )}
        </>
      )}

      {showResults && (
        <>
          <div className="progress" aria-live="polite">
            <div className="bar">
              <div style={{ width: `${state.rows.length ? (finished / state.rows.length) * 100 : 0}%` }} />
            </div>
            <p>
              {finished} of {state.rows.length} done
              {" · "}
              <b className="t-phishing">{tally("phishing")} phishing</b>
              {" · "}
              <b className="t-suspicious">{tally("suspicious")} suspicious</b>
              {" · "}
              <b className="t-safe">{tally("safe")} safe</b>
              {state.rows.some((r) => r.status === "error") &&
                ` · ${state.rows.filter((r) => r.status === "error").length} failed`}
            </p>
          </div>
          {state.error && (
            <p className="err-text" role="alert">
              {state.error}
            </p>
          )}
          <Results rows={state.rows} />
          {!busy && (
            <button type="button" className="primary" onClick={newBatch}>
              New batch
            </button>
          )}
        </>
      )}
    </main>
  );
}
