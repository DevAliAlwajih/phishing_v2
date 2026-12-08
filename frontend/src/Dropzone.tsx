import { useRef, useState } from "react";
import { MAX_FILES } from "./limits";

interface Props {
  disabled: boolean;
  count: number;
  onFiles: (files: File[]) => void;
}

export function Dropzone({ disabled, count, onFiles }: Props) {
  const input = useRef<HTMLInputElement>(null);
  const [over, setOver] = useState(false);

  return (
    <div
      className={`dropzone${over ? " over" : ""}${disabled ? " disabled" : ""}`}
      onDragOver={(e) => {
        e.preventDefault();
        if (!disabled) setOver(true);
      }}
      onDragLeave={() => setOver(false)}
      onDrop={(e) => {
        e.preventDefault();
        setOver(false);
        if (!disabled) onFiles(Array.from(e.dataTransfer.files));
      }}
    >
      <p className="dz-title">Drop .eml files here</p>
      <p className="muted">
        or{" "}
        <button type="button" className="link" disabled={disabled} onClick={() => input.current?.click()}>
          choose files
        </button>{" "}
        · up to {MAX_FILES} files, 2 MB each · {count}/{MAX_FILES} selected
      </p>
      <input
        ref={input}
        type="file"
        accept=".eml,message/rfc822"
        multiple
        hidden
        onChange={(e) => {
          onFiles(Array.from(e.target.files ?? []));
          e.target.value = ""; // allow re-picking the same file
        }}
      />
    </div>
  );
}
