// Keep in sync with backend (api.MaxFiles, emlparse.DefaultLimits.MaxBytes).
// These are a convenience: the server enforces the real limits.
export const MAX_FILES = 20;
export const MAX_FILE_BYTES = 2 * 1024 * 1024;

export interface Picked {
  accepted: File[];
  rejected: { name: string; reason: string }[];
}

/** Filters a user selection against client-side limits. Pure, easy to test. */
export function pickFiles(existing: File[], incoming: File[]): Picked {
  const accepted: File[] = [];
  const rejected: Picked["rejected"] = [];
  const seen = new Set(existing.map(key));
  for (const f of incoming) {
    if (!f.name.toLowerCase().endsWith(".eml")) {
      rejected.push({ name: f.name, reason: "not an .eml file" });
    } else if (f.size > MAX_FILE_BYTES) {
      rejected.push({ name: f.name, reason: "larger than 2 MB" });
    } else if (f.size === 0) {
      rejected.push({ name: f.name, reason: "empty file" });
    } else if (seen.has(key(f))) {
      rejected.push({ name: f.name, reason: "already added" });
    } else if (existing.length + accepted.length >= MAX_FILES) {
      rejected.push({ name: f.name, reason: `limit is ${MAX_FILES} files` });
    } else {
      seen.add(key(f));
      accepted.push(f);
    }
  }
  return { accepted, rejected };
}

const key = (f: File) => `${f.name}:${f.size}:${f.lastModified}`;
