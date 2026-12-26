export function formatTimestamp(isoUtc: string, timeZone = "Asia/Kolkata"): string {
  try {
    const dt = new Date(isoUtc);
    return new Intl.DateTimeFormat("en-IN", {
      timeZone,
      year: "numeric",
      month: "short",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      hour12: false,
    }).format(dt);
  } catch {
    return isoUtc;
  }
}
