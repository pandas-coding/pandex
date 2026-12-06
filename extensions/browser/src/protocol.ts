export type EntrySummary = { id: string; title: string; username: string };
export type EntryReveal = EntrySummary & { password: string };

type Request =
  | { type: "hello"; client: string; version: number }
  | { type: "status" }
  | { type: "query"; origin: string }
  | { type: "get"; id: string }
  | { type: "save"; origin: string; fields: string[] };

export type Response =
  | { type: "hello"; version: number }
  | { type: "status"; locked: boolean }
  | { type: "matches"; entries: EntrySummary[] }
  | { type: "entry"; entry: EntryReveal }
  | { type: "saved"; accepted: boolean }
  | { type: "error"; code: string };

export const PROTOCOL_VERSION = 1;

export function request(type: Request["type"], data: Record<string, unknown> = {}): Request {
  return { type, ...data } as Request;
}

export function currentOrigin(): string {
  return new URL(window.location.href).origin;
}

export function isMatchResponse(value: unknown): value is { type: "matches"; entries: EntrySummary[] } {
  return typeof value === "object" && value !== null && (value as { type?: unknown }).type === "matches";
}
