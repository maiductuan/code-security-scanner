export async function fetchRemoteReport(endpoint: string) {
  return fetch(endpoint, { signal: AbortSignal.timeout(5000) });
}
