/** Return the URL when it is an absolute http or https link, otherwise null. */
export function safeHref(value: unknown): string | null {
  if (typeof value !== "string" || value.length > 2048) return null;
  let url: URL;
  try {
    url = new URL(value.trim());
  } catch {
    return null;
  }
  return url.protocol === "http:" || url.protocol === "https:" ? url.href : null;
}

const NEXT_BASE = "http://crab.invalid";

/**
 * Return `value` when it is a same-origin application path to open after sign-in, otherwise "/".
 * `value` is the already-decoded `next` parameter. The URL parser drops tabs and newlines, reads a backslash
 * as a slash and removes dot segments, so `/\t/host`, `/\host` and `/.//host` would all become the
 * protocol-relative `//host`, which the router refuses to navigate to. Such values, control characters,
 * spaces and the login page itself fall back to the dashboard.
 */
export function safeNextPath(value: string | null): string {
  if (!value || value.length > 2048 || !value.startsWith("/") || value.startsWith("//")) return "/";
  if (/[\u0000- \u007f\\]/.test(value)) return "/";
  let url: URL;
  try {
    url = new URL(value, NEXT_BASE);
  } catch {
    return "/";
  }
  if (url.origin !== NEXT_BASE || url.pathname.startsWith("//")) return "/";
  if (url.pathname === "/login" || url.pathname.startsWith("/login/")) return "/";
  return value;
}
