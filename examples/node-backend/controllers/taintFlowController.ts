import path from 'node:path';
import vm from 'node:vm';
import { fetchRemoteReport } from '../services/reportSink';

// 1. Cross-File Tainted SSRF (SEC-TAINT-SSRF)
export async function proxyReportUnsafe(req: any, res: any) {
  const target = req.query.reportUrl;
  const response = await fetchRemoteReport(target);
  res.send(await response.text());
}


// 2. Open Redirect via Destructured Query (SEC-API-003 / SEC-TAINT-REDIRECT)
export function redirectNextUnsafe(req: any, res: any) {
  const { next } = req.query;
  return res.redirect(next);
}


// 3. Path Traversal via res.sendFile (SEC-FILE-001)
export function downloadUploadUnsafe(req: any, res: any) {
  return res.sendFile(path.resolve(__dirname, 'uploads', req.params.file));
}


// 4. Code Injection via vm.runInContext (SEC-INJ-003)
export function evalSandboxUnsafe(req: any, res: any) {
  const sandbox = vm.createContext({ result: null });
  const output = vm.runInContext(req.body.script, sandbox);
  res.json({ output });
}
