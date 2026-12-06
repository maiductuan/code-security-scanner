import path from 'node:path';

// 1. Function-Scoped Taint Isolation (req.query in logInput does NOT leak to healthCheck)
export function logInputSafe(req: any): number {
  const target = req.query.reportUrl;
  return String(target || '').length;
}

export async function healthCheckSafe() {
  const target = 'https://status.example.com/health';
  return fetch(target, { signal: AbortSignal.timeout(5000) });
}


// 2. Safe Redirect via Fixed Allowlist Switch
export function redirectNextSafe(req: any, res: any) {
  switch (req.query.next) {
    case 'billing':
      return res.redirect('/billing');
    default:
      return res.redirect('/home');
  }
}


// 3. Safe File Download (basename + explicit prefix verification)
export function downloadUploadSafe(req: any, res: any) {
  const safeName = path.basename(String(req.params.file || 'readme.txt'));
  return res.sendFile(safeName, { root: path.join(__dirname, 'uploads') });
}
