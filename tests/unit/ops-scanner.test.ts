import { describe, it, expect } from 'vitest';
import { analyzeOomMemory } from '../../src/scanners/ops/analyzers/oom-memory.js';
import { analyzeTimeoutResilience } from '../../src/scanners/ops/analyzers/timeout-resilience.js';
import { analyzeResourceLeaks } from '../../src/scanners/ops/analyzers/resource-leaks.js';
import { analyzeOpsPerformance } from '../../src/scanners/ops/analyzers/performance-ops.js';
import { analyzeDbOps } from '../../src/scanners/ops/analyzers/db-ops.js';
import { OperationsScanner } from '../../src/scanners/ops/index.js';
import { DEFAULT_CONFIG } from '../../src/config/defaults.js';
import type { ScanFileContext } from '../../src/types/scanner.js';
import type { DeepScanConfig } from '../../src/types/config.js';

function makeContext(
  content: string,
  filePath: string,
  language: string,
  config: DeepScanConfig = DEFAULT_CONFIG,
): ScanFileContext {
  return {
    filePath,
    content,
    language,
    tree: null,
    parser: null,
    config,
    rules: [],
  };
}

describe('Operations & OOM-Kill Reliability Scanner', () => {
  describe('OPS-OOM-001: Unbounded Database & ORM Queries', () => {
    it('should detect unbounded Prisma, Sequelize, TypeORM, Mongoose, and Knex queries without pagination', () => {
      const jsCode = `
async function listData() {
  const a = await prisma.order.findMany({ where: { status: 'paid' } });
  const b = await Order.findAll({ where: { active: true } });
  const c = await orderRepository.find();
  const d = await User.find({ role: 'member' });
  const e = await knex('invoices').select('*');
  return { a, b, c, d, e };
}
`;
      const findings = analyzeOomMemory(makeContext(jsCode, 'src/services/orderService.ts', 'typescript'));
      const oom001 = findings.filter(f => f.ruleId === 'OPS-OOM-001');
      expect(oom001.length).toBe(5);
    });

    it('should NOT flag paginated queries, Array.find(), or single-record WHERE id queries', () => {
      const safeJsCode = `
async function listSafeData(items, id) {
  const a = await prisma.order.findMany({ take: 50, skip: 0 });
  const b = await Order.findAll({ limit: 25, offset: 0 });
  const c = await orderRepository.find({ take: 20 });
  const d = await User.find({ role: 'member' }).limit(20);
  const e = await knex('invoices').select('*').limit(100);
  const f = Items.find(x => x.id === id);
  const g = await db.query('SELECT * FROM users WHERE id = ?', [id]);
  const h = await db.query('SELECT COUNT(*) FROM orders');
  return { a, b, c, d, e, f, g, h };
}
`;
      const findings = analyzeOomMemory(makeContext(safeJsCode, 'src/services/orderService.ts', 'typescript'));
      expect(findings.length).toBe(0);
    });

    it('should detect unbounded Django, SQLAlchemy, and Python raw SELECT, while ignoring Paginator and slices', () => {
      const pyBad = `
def get_users(cursor):
    users = User.objects.all()
    rows = session.query(AuditLog).all()
    cursor.execute("SELECT * FROM events")
    events = cursor.fetchall()
    return users, rows, events
`;
      const badFindings = analyzeOomMemory(makeContext(pyBad, 'app/views.py', 'python'));
      expect(badFindings.filter(f => f.ruleId === 'OPS-OOM-001').length).toBe(3);

      const pySafe = `
class UserViewSet:
    queryset = User.objects.all()

def get_users_safe(cursor, page_number, user_id):
    paginator = Paginator(User.objects.all(), 25)
    limited = User.objects.all()[:50]
    rows = session.query(AuditLog).limit(50).all()
    cursor.execute("SELECT * FROM events LIMIT %s", (50,))
    cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))
    return paginator.get_page(page_number), limited, rows
`;
      const safeFindings = analyzeOomMemory(makeContext(pySafe, 'app/views.py', 'python'));
      expect(safeFindings.length).toBe(0);
    });

    it('should detect Laravel Model::all() and DB::table()->get(), while ignoring $request->all() and paginated queries', () => {
      const phpCode = `<?php
class ReportController {
    public function bad() {
        $users = User::all();
        $logs = DB::table('logs')->get();
        return [$users, $logs];
    }
    public function safe(Request $request) {
        $input = $request->all();
        $cfg = Config::all();
        $users = User::query()->paginate(20);
        $logs = DB::table('logs')->limit(50)->get();
        return [$input, $cfg, $users, $logs];
    }
}
`;
      const findings = analyzeOomMemory(makeContext(phpCode, 'app/Http/Controllers/ReportController.php', 'php'));
      const oom001 = findings.filter(f => f.ruleId === 'OPS-OOM-001');
      expect(oom001.length).toBe(2);
      expect(oom001.map(f => f.location.startLine)).toEqual([4, 5]);
    });

    it('should detect Java repository.findAll(), Go GORM Find, Ruby .all, and C# ToList without pagination', () => {
      const javaBad = `
public class OrderCtrl {
    public List<Order> all() { return orderRepository.findAll(); }
    public List<Order> jpa(EntityManager em) { return em.createQuery("SELECT o FROM Order o").getResultList(); }
    public Page<Order> safe() { return orderRepository.findAll(PageRequest.of(0, 20)); }
}
`;
      expect(analyzeOomMemory(makeContext(javaBad, 'OrderCtrl.java', 'java')).length).toBe(2);

      const goCode = `package main
func list(db *gorm.DB) {
    var users []User
    db.Find(&users)
    db.Limit(50).Find(&users)
}
`;
      expect(analyzeOomMemory(makeContext(goCode, 'repo.go', 'go')).length).toBe(1);

      const rubyCode = `class OrdersController
  def bad
    render json: Order.all
  end
  def safe
    render json: Order.all.limit(50)
  end
end
`;
      expect(analyzeOomMemory(makeContext(rubyCode, 'orders_controller.rb', 'ruby')).length).toBe(1);

      const csCode = `public class Repo {
  public async Task<List<Order>> Bad() => await _context.Orders.ToListAsync();
  public async Task<List<Order>> Safe() => await _context.Orders.Take(50).ToListAsync();
}
`;
      expect(analyzeOomMemory(makeContext(csCode, 'Repo.cs', 'csharp')).length).toBe(1);
    });
  });

  describe('OPS-OOM-002, OPS-OOM-003, OPS-OOM-004: Buffering, Client Limit & Unbounded Cache', () => {
    it('should detect unbounded multer memoryStorage, express 100mb body limit, and Go io.ReadAll(r.Body)', () => {
      const nodeBad = `
const upload = multer({ storage: multer.memoryStorage() });
app.use(express.json({ limit: '100mb' }));
`;
      const nodeFindings = analyzeOomMemory(makeContext(nodeBad, 'server.js', 'javascript'));
      expect(nodeFindings.filter(f => f.ruleId === 'OPS-OOM-002').length).toBe(2);

      const nodeSafe = `
const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 5 * 1024 * 1024 } });
app.use(express.json({ limit: '2mb' }));
`;
      expect(analyzeOomMemory(makeContext(nodeSafe, 'server.js', 'javascript')).length).toBe(0);

      const goBad = `package main
func upload(w http.ResponseWriter, r *http.Request) {
    data, _ := io.ReadAll(r.Body)
    _ = data
}`;
      expect(analyzeOomMemory(makeContext(goBad, 'upload.go', 'go')).length).toBe(1);
    });

    it('should detect client-controlled pagination limit without Math.min clamping', () => {
      const bad = `
app.get('/orders', async (req, res) => {
  const limit = Number(req.query.limit) || 20;
  const rows = await prisma.order.findMany({ take: limit });
  res.json(rows);
});
`;
      const badFindings = analyzeOomMemory(makeContext(bad, 'routes/orders.ts', 'typescript'));
      expect(badFindings.some(f => f.ruleId === 'OPS-OOM-003')).toBe(true);

      const safe = `
app.get('/orders', async (req, res) => {
  const limit = Math.min(Math.max(1, Number(req.query.limit) || 20), 100);
  const rows = await prisma.order.findMany({ take: limit, skip: 0 });
  res.json(rows);
});
`;
      expect(analyzeOomMemory(makeContext(safe, 'routes/orders.ts', 'typescript')).length).toBe(0);
    });

    it('should detect unbounded module-level cache without eviction, while ignoring LRUCache', () => {
      const bad = `
const sessionCache = new Map();
export function saveSession(id, data) {
  sessionCache.set(id, data);
}
`;
      expect(analyzeOomMemory(makeContext(bad, 'src/cache.ts', 'typescript')).some(f => f.ruleId === 'OPS-OOM-004')).toBe(true);

      const safe = `
const sessionCache = new LRUCache({ max: 500 });
export function saveSession(id, data) {
  sessionCache.set(id, data);
}
`;
      expect(analyzeOomMemory(makeContext(safe, 'src/cache.ts', 'typescript')).length).toBe(0);
    });
  });

  describe('OPS-RES-001..003: Timeouts, Retries & Pool Limits', () => {
    it('should detect missing HTTP timeouts and ignore configured timeouts', () => {
      const goCode = `package main
func fetch() {
  bad := &http.Client{}
  good := &http.Client{Timeout: 5 * time.Second}
  _, _ = bad, good
}`;
      const goFindings = analyzeTimeoutResilience(makeContext(goCode, 'client.go', 'go'));
      expect(goFindings.filter(f => f.ruleId === 'OPS-RES-001').length).toBe(1);

      const pyCode = `
def sync():
    r1 = requests.get("https://example.com")
    r2 = requests.get("https://example.com", timeout=5)
    return r1, r2
`;
      const pyFindings = analyzeTimeoutResilience(makeContext(pyCode, 'sync.py', 'python'));
      expect(pyFindings.filter(f => f.ruleId === 'OPS-RES-001').length).toBe(1);

      const jsCode = `
const badClient = axios.create({ baseURL: 'https://api.example.com' });
const goodClient = axios.create({ baseURL: 'https://api.example.com', timeout: 5000 });
`;
      const jsFindings = analyzeTimeoutResilience(makeContext(jsCode, 'src/http.ts', 'typescript'));
      expect(jsFindings.filter(f => f.ruleId === 'OPS-RES-001').length).toBe(1);
    });

    it('should detect unbounded retry loops and unsafe pool configurations', () => {
      const code = `
const pool = mysql.createPool({ host: 'localhost', connectionLimit: 0 });
async function retryCall() {
  while (true) {
    await fetch('https://api.example.com/health', { signal: AbortSignal.timeout(1000) });
  }
}
`;
      const findings = analyzeTimeoutResilience(makeContext(code, 'src/worker.ts', 'typescript'));
      expect(findings.some(f => f.ruleId === 'OPS-RES-002')).toBe(true);
      expect(findings.some(f => f.ruleId === 'OPS-RES-003')).toBe(true);

      const boundedCode = `
const pool = mysql.createPool({ host: 'localhost', connectionLimit: 20 });
async function retryCall(maxRetries = 3) {
  let attempts = 0;
  while (true) {
    if (++attempts > maxRetries) break;
    await fetch('https://api.example.com/health', { signal: AbortSignal.timeout(1000) });
  }
}
`;
      expect(analyzeTimeoutResilience(makeContext(boundedCode, 'src/worker.ts', 'typescript')).length).toBe(0);
    });
  });

  describe('OPS-LEAK-001..003: Resource, Timer & Per-Request Client Leaks', () => {
    it('should detect unclosed pool connection and per-request PrismaClient, while ignoring module-level clients and finally releases', () => {
      const bad = `
const topLevelPool = new Pool();
app.get('/users', async (req, res) => {
  const prisma = new PrismaClient();
  const client = await pool.connect();
  const result = await client.query('SELECT 1');
  res.json(result);
});
`;
      const findings = analyzeResourceLeaks(makeContext(bad, 'src/routes/users.ts', 'typescript'));
      expect(findings.some(f => f.ruleId === 'OPS-LEAK-001')).toBe(true);
      expect(findings.some(f => f.ruleId === 'OPS-LEAK-003')).toBe(true);

      const safe = `
const prisma = new PrismaClient();
app.get('/users', async (req, res) => {
  const client = await pool.connect();
  try {
    const result = await client.query('SELECT 1');
    res.json(result);
  } finally {
    client.release();
  }
});
`;
      expect(analyzeResourceLeaks(makeContext(safe, 'src/routes/users.ts', 'typescript')).length).toBe(0);
    });

    it('should detect uncleaned setInterval inside route/useEffect without clearInterval', () => {
      const bad = `
app.get('/stream', (req, res) => {
  setInterval(() => res.write('ping\\n'), 1000);
});
`;
      expect(analyzeResourceLeaks(makeContext(bad, 'src/routes/stream.ts', 'typescript')).some(f => f.ruleId === 'OPS-LEAK-002')).toBe(true);
    });
  });

  describe('OPS-PERF-001..004: N+1, Blocking Sync I/O, Promise.all Fan-Out & ReDoS', () => {
    it('should detect N+1 query in loop while skipping batch/chunk loops', () => {
      const bad = `
async function loadDetails(orders) {
  for (const order of orders) {
    const user = await prisma.user.findUnique({ where: { id: order.userId } });
    order.user = user;
  }
}
`;
      expect(analyzeOpsPerformance(makeContext(bad, 'src/orders.ts', 'typescript')).some(f => f.ruleId === 'OPS-PERF-001')).toBe(true);

      const safeBatch = `
async function processBatches(items) {
  for (let i = 0; i < items.length; i += 100) {
    const chunk = items.slice(i, i + 100);
    await db.query('INSERT INTO logs VALUES ?', [chunk]);
  }
}
`;
      expect(analyzeOpsPerformance(makeContext(safeBatch, 'src/orders.ts', 'typescript')).length).toBe(0);
    });

    it('should detect blocking sync I/O inside async route handler, unbounded Promise.all, and ReDoS', () => {
      const bad = `
const startupCfg = fs.readFileSync('/etc/app.json', 'utf-8');
const redosRe = /^([a-zA-Z0-9]+)+$/;
app.get('/export', async (req, res) => {
  const buf = fs.readFileSync('/var/data/big.bin');
  const results = await Promise.all(req.body.ids.map(async (id) => fetch('/api/' + id)));
  res.send({ buf, results });
});
`;
      const findings = analyzeOpsPerformance(makeContext(bad, 'src/routes/export.ts', 'typescript'));
      const perf002 = findings.filter(f => f.ruleId === 'OPS-PERF-002');
      expect(perf002.length).toBe(1);
      expect(perf002[0].location.startLine).toBe(5);
      expect(findings.some(f => f.ruleId === 'OPS-PERF-003')).toBe(true);
      expect(findings.some(f => f.ruleId === 'OPS-PERF-004')).toBe(true);
    });
  });

  describe('OperationsScanner Orchestration', () => {
    it('should filter findings by severity and respect rules.exclude', async () => {
      const config: DeepScanConfig = {
        ...DEFAULT_CONFIG,
        scanners: {
          ...DEFAULT_CONFIG.scanners,
          ops: { enabled: true, severity: ['high'] },
        },
        rules: {
          include: ['*'],
          exclude: ['OPS-RES-001'],
          custom: [],
        },
      };

      const scanner = new OperationsScanner();
      await scanner.initialize(config);

      const code = `
const client = axios.create({ baseURL: 'https://example.com' });
app.get('/all', async (req, res) => {
  const items = await prisma.item.findMany();
  res.json(items);
});
`;
      const findings = await scanner.scanFile(makeContext(code, 'src/api.ts', 'typescript', config));
      expect(findings.some(f => f.ruleId === 'OPS-OOM-001')).toBe(true);
      expect(findings.some(f => f.ruleId === 'OPS-RES-001')).toBe(false);
    });
  });

  describe('OOM Pagination & Load-All Upgrades', () => {
    it('flags multi-line SQL without LIMIT (even with OFFSET) and unbounded Supabase queries (OPS-OOM-001)', () => {
      const bad = `
async function loadFindings(pool, supabase) {
  const rows = await pool.query(\`
    SELECT id, title, severity
    FROM findings
    WHERE project_id = $1
    OFFSET $2
  \`, [projectId, offset]);

  const { data } = await supabase
    .from('findings')
    .select('id, title');

  return { rows, data };
}
`;
      const findings = analyzeOomMemory(makeContext(bad, 'src/routes/findings.ts', 'typescript'));
      const oom001 = findings.filter(f => f.ruleId === 'OPS-OOM-001');
      expect(oom001.length).toBe(2);

      const safe = `
async function loadFindingsSafe(pool, supabase) {
  const rows = await pool.query(\`
    SELECT id, title
    FROM findings
    WHERE project_id = $1
    LIMIT $2 OFFSET $3
  \`, [projectId, 25, 0]);

  const { data } = await supabase
    .from('findings')
    .select('id, title')
    .range(0, 24);

  const { count } = await supabase
    .from('findings')
    .select('id', { count: 'exact', head: true });

  return { rows, data, count };
}
`;
      const safeFindings = analyzeOomMemory(makeContext(safe, 'src/routes/findings.ts', 'typescript'));
      expect(safeFindings.filter(f => f.ruleId === 'OPS-OOM-001').length).toBe(0);
    });

    it('flags Next.js searchParams and FastAPI Query passed unclamped to SQL LIMIT (OPS-OOM-003)', () => {
      const nextBad = `
export async function GET(req: NextRequest) {
  const pageSize = Number(req.nextUrl.searchParams.get('pageSize') ?? 25);
  const rows = await pool.query(
    'SELECT id, title FROM findings LIMIT $1 OFFSET $2',
    [pageSize, 0],
  );
  return Response.json(rows);
}
`;
      const nextFindings = analyzeOomMemory(makeContext(nextBad, 'app/api/findings/route.ts', 'typescript'));
      expect(nextFindings.some(f => f.ruleId === 'OPS-OOM-003')).toBe(true);

      const nextSafe = `
export async function GET(req: NextRequest) {
  const rawSize = Number(req.nextUrl.searchParams.get('pageSize') ?? 25);
  const pageSize = Math.min(Math.max(1, rawSize), 100);
  const rows = await pool.query(
    'SELECT id, title FROM findings LIMIT $1 OFFSET $2',
    [pageSize, 0],
  );
  return Response.json(rows);
}
`;
      expect(
        analyzeOomMemory(makeContext(nextSafe, 'app/api/findings/route.ts', 'typescript')).some(
          f => f.ruleId === 'OPS-OOM-003',
        ),
      ).toBe(false);

      const fastapiBad = `
@app.get("/findings")
def list_findings(limit: int = Query(50)):
    cursor.execute("SELECT id FROM findings LIMIT %s", (limit,))
    return cursor.fetchall()
`;
      expect(
        analyzeOomMemory(makeContext(fastapiBad, 'api/routes.py', 'python')).some(
          f => f.ruleId === 'OPS-OOM-003',
        ),
      ).toBe(true);

      const fastapiSafe = `
@app.get("/findings")
def list_findings(limit: int = Query(50, le=100)):
    cursor.execute("SELECT id FROM findings LIMIT %s", (limit,))
    return cursor.fetchall()
`;
      expect(
        analyzeOomMemory(makeContext(fastapiSafe, 'api/routes.py', 'python')).some(
          f => f.ruleId === 'OPS-OOM-003',
        ),
      ).toBe(false);
    });

    it('flags excessive hardcoded load-all limits while ignoring small pages and batch jobs (OPS-OOM-005)', () => {
      const bad = `
async function listAll(pool, prisma) {
  const rows = await pool.query('SELECT * FROM findings ORDER BY id DESC LIMIT 500');
  const users = await prisma.user.findMany({ take: 5000 });
  return { rows, users };
}
`;
      const findings = analyzeOomMemory(makeContext(bad, 'src/services/report.ts', 'typescript'));
      const oom005 = findings.filter(f => f.ruleId === 'OPS-OOM-005');
      expect(oom005.length).toBe(2);
      expect(oom005.every(f => f.severity === 'medium')).toBe(true);

      const safe = `
async function listPagedAndBatch(pool, prisma) {
  const rows = await pool.query('SELECT id, title FROM findings LIMIT 50 OFFSET $1', [0]);
  // Export batch stream
  const batchChunk = await prisma.user.findMany({ take: 1000, skip: 0 });
  return { rows, batchChunk };
}
`;
      expect(
        analyzeOomMemory(makeContext(safe, 'src/services/report.ts', 'typescript')).filter(
          f => f.ruleId === 'OPS-OOM-005',
        ).length,
      ).toBe(0);
    });
  });

  describe('Database Operations & Locking Analyzer (OPS-DB-001..004)', () => {
    it('flags external HTTP I/O inside DB transactions and safe out-of-tx ordering (OPS-DB-001)', () => {
      const bad = `
async function fulfillOrder(prisma, orderId) {
  return prisma.$transaction(async (tx) => {
    await tx.order.update({ where: { id: orderId }, data: { status: 'charging' } });
    await fetch('https://payments.example.com/charge', { method: 'POST', signal: AbortSignal.timeout(5000) });
  });
}
`;
      const findings = analyzeDbOps(makeContext(bad, 'src/services/orders.ts', 'typescript'));
      expect(findings.some(f => f.ruleId === 'OPS-DB-001')).toBe(true);

      const safe = `
async function fulfillOrderSafe(prisma, orderId) {
  await fetch('https://payments.example.com/charge', { method: 'POST', signal: AbortSignal.timeout(5000) });
  return prisma.$transaction(async (tx) => {
    return tx.order.update({ where: { id: orderId }, data: { status: 'paid' } });
  });
}
`;
      expect(analyzeDbOps(makeContext(safe, 'src/services/orders.ts', 'typescript')).length).toBe(0);
    });

    it('flags manual DB transactions missing rollback and passes with catch/defer rollback (OPS-DB-002)', () => {
      const bad = `
async function debit(pool, accountId, amount) {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query('UPDATE accounts SET balance = balance - $1 WHERE id = $2', [amount, accountId]);
    await client.query('COMMIT');
  } finally {
    client.release();
  }
}
`;
      expect(
        analyzeDbOps(makeContext(bad, 'src/services/wallet.ts', 'typescript')).some(
          f => f.ruleId === 'OPS-DB-002',
        ),
      ).toBe(true);

      const safe = `
async function debitSafe(pool, accountId, amount) {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query('UPDATE accounts SET balance = balance - $1 WHERE id = $2', [amount, accountId]);
    await client.query('COMMIT');
  } catch (err) {
    await client.query('ROLLBACK');
    throw err;
  } finally {
    client.release();
  }
}
`;
      expect(
        analyzeDbOps(makeContext(safe, 'src/services/wallet.ts', 'typescript')).some(
          f => f.ruleId === 'OPS-DB-002',
        ),
      ).toBe(false);
    });

    it('flags blocking row locks without NOWAIT/SKIP LOCKED and unbounded pool config (OPS-DB-003)', () => {
      const bad = `
const pool = new Pool({ connectionString: process.env.DATABASE_URL });
async function claimJob(client) {
  const res = await client.query('SELECT id FROM jobs WHERE status = $1 FOR UPDATE', ['queued']);
  return res.rows[0];
}
`;
      const findings = analyzeDbOps(makeContext(bad, 'src/workers/jobs.ts', 'typescript'));
      expect(findings.filter(f => f.ruleId === 'OPS-DB-003').length).toBe(2);

      const safe = `
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  max: 20,
  connectionTimeoutMillis: 3000,
});
async function claimJobSafe(client) {
  const res = await client.query('SELECT id FROM jobs WHERE status = $1 FOR UPDATE SKIP LOCKED', ['queued']);
  return res.rows[0];
}
`;
      expect(
        analyzeDbOps(makeContext(safe, 'src/workers/jobs.ts', 'typescript')).some(
          f => f.ruleId === 'OPS-DB-003',
        ),
      ).toBe(false);
    });

    it('flags persistent/unclosed pg.Client, psycopg2.connect, and Go sql.Conn while allowing pools/context managers (OPS-DB-004)', () => {
      const nodeBad = `
import { Client } from 'pg';
const persistentClient = new Client({ connectionString: process.env.DATABASE_URL });
persistentClient.connect();
`;
      expect(
        analyzeDbOps(makeContext(nodeBad, 'src/db/client.ts', 'typescript')).some(
          f => f.ruleId === 'OPS-DB-004',
        ),
      ).toBe(true);

      const pyBad = `
import psycopg2
def run_query():
    conn = psycopg2.connect(dsn)
    cur = conn.cursor()
    cur.execute("SELECT 1")
`;
      expect(
        analyzeDbOps(makeContext(pyBad, 'app/db.py', 'python')).some(
          f => f.ruleId === 'OPS-DB-004',
        ),
      ).toBe(true);

      const pySafe = `
import psycopg2
def run_query_safe():
    with psycopg2.connect(dsn) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT 1")
`;
      expect(
        analyzeDbOps(makeContext(pySafe, 'app/db.py', 'python')).some(
          f => f.ruleId === 'OPS-DB-004',
        ),
      ).toBe(false);

      const goBad = `
func doWork(ctx context.Context, db *sql.DB) error {
    conn, err := db.Conn(ctx)
    if err != nil {
        return err
    }
    return conn.PingContext(ctx)
}
`;
      expect(
        analyzeDbOps(makeContext(goBad, 'internal/repo.go', 'go')).some(
          f => f.ruleId === 'OPS-DB-004',
        ),
      ).toBe(true);

      const goSafe = `
func doWorkSafe(ctx context.Context, db *sql.DB) error {
    conn, err := db.Conn(ctx)
    if err != nil {
        return err
    }
    defer conn.Close()
    return conn.PingContext(ctx)
}
`;
      expect(
        analyzeDbOps(makeContext(goSafe, 'internal/repo.go', 'go')).some(
          f => f.ruleId === 'OPS-DB-004',
        ),
      ).toBe(false);
    });

    it('ignores GROUP BY aggregate queries and SELECT 1 existence checks in OPS-OOM-001', () => {
      const safeSql = `
async function getSummary(client, scanIds, workspaceId, installId) {
  const agg = await client.query(\`
    SELECT
      scan_id,
      pillar,
      COUNT(*) FILTER (WHERE severity = 'critical')::int AS critical_count
    FROM findings
    WHERE scan_id = ANY($1::uuid[])
    GROUP BY scan_id, pillar
  \`, [scanIds]);

  const linked = await client.query(
    \`SELECT 1 FROM github_app_installations WHERE workspace_id = $1 AND installation_id = $2\`,
    [workspaceId, installId],
  );
  return { agg, linked };
}
`;
      const findings = analyzeOomMemory(makeContext(safeSql, 'src/api/dashboard/route.ts', 'typescript'));
      expect(findings.filter(f => f.ruleId === 'OPS-OOM-001').length).toBe(0);
    });

    it('flags external fetch/LLM SDK calls inside withWorkspaceDb/withUserContext wrappers (OPS-DB-001)', () => {
      const badFetch = `
async function explain(ctx, id) {
  return withWorkspaceDb(ctx, async (client) => {
    const res = await client.query('SELECT id FROM scans WHERE id = $1', [id]);
    await fetch('https://api.example.com/notify', { method: 'POST', signal: AbortSignal.timeout(5000) });
    return res.rows[0];
  });
}
`;
      expect(
        analyzeDbOps(makeContext(badFetch, 'src/api/scans/route.ts', 'typescript')).some(
          f => f.ruleId === 'OPS-DB-001',
        ),
      ).toBe(true);

      const badLlm = `
async function summarize(pool, userId, model) {
  return withUserContext(pool, userId, 'user', async (client) => {
    const res = await client.query('SELECT id FROM findings WHERE id = $1', [userId]);
    const ai = await model.generateContent('Summarize findings');
    return { row: res.rows[0], ai };
  });
}
`;
      expect(
        analyzeDbOps(makeContext(badLlm, 'src/api/scans/ai.ts', 'typescript')).some(
          f => f.ruleId === 'OPS-DB-001',
        ),
      ).toBe(true);

      const safePureDb = `
async function getMembers(ctx) {
  return withWorkspaceDb(ctx, async (client) => {
    return client.query('SELECT id, role FROM workspace_members WHERE workspace_id = $1 LIMIT 50', [ctx.workspace.id]);
  });
}
`;
      expect(
        analyzeDbOps(makeContext(safePureDb, 'src/api/members/route.ts', 'typescript')).length,
      ).toBe(0);
    });
  });

  describe('Language & Token Scope Guards (OPS-PERF-001, OPS-PERF-004)', () => {
    it('skips C++ std::find inside loops while still flagging Laravel User::find($id) (OPS-PERF-001)', () => {
      const cppCode = `
void syncTrips(const std::vector<Trip*>& trips) {
  for (auto* to : trips) {
    auto it = std::find(createdTrips.begin(), createdTrips.end(), to);
  }
}
`;
      expect(analyzeOpsPerformance(makeContext(cppCode, 'commands/divelist.cpp', 'cpp')).length).toBe(0);

      const phpCode = `
foreach ($ids as $id) {
  $u = User::find($id);
}
`;
      expect(
        analyzeOpsPerformance(makeContext(phpCode, 'app/Http/Controllers/UserController.php', 'php')).some(
          f => f.ruleId === 'OPS-PERF-001',
        ),
      ).toBe(true);
    });

    it('only checks actual regex literals and constructors for ReDoS and ignores delimiter-separated linear regexes (OPS-PERF-004)', () => {
      const pyHtmlStr = `
html = '.map(x=>"<tr><td class=mono>"+x.id+"</td><td>"+sev(x.severity)+"</td></tr>").join("")'
`;
      expect(analyzeOpsPerformance(makeContext(pyHtmlStr, 'server/studio.py', 'python')).length).toBe(0);

      const linearRegex = `
const isKey = /^[a-z]+(?:[_.-][a-z]+)+$/.test(assignedVal);
`;
      expect(analyzeOpsPerformance(makeContext(linearRegex, 'src/parser.ts', 'typescript')).length).toBe(0);

      const realRedos = `
const bad1 = /(a+)+$/;
const bad2 = re.compile(r'(a+)+');
`;
      expect(
        analyzeOpsPerformance(makeContext(realRedos, 'src/validator.ts', 'typescript')).filter(
          f => f.ruleId === 'OPS-PERF-004',
        ).length,
      ).toBe(2);
      expect(
        analyzeOpsPerformance(makeContext(`re.compile(r'(a+)+')`, 'app/val.py', 'python')).some(
          f => f.ruleId === 'OPS-PERF-004',
        ),
      ).toBe(true);
    });
  });

  describe('Long Multi-line SQL Subqueries & Correlated Subqueries (OPS-OOM-001, OPS-PERF-005)', () => {
    it('flags long 30+ line SQL SELECT with nested COUNT(*) and LATERAL LIMIT 1 when outer LIMIT is missing (OPS-OOM-001)', () => {
      const badLongSql = `
async function listRepos(client, workspaceId) {
  const res = await client.query(
    \`SELECT
       p.id,
       p.name,
       p.source_type,
       p.repo_full_name,
       p.git_host,
       p.default_branch,
       p.deploy_url,
       p.auto_scan_on_push,
       p.github_installation_id,
       p.created_at,
       p.updated_at,
       p.is_archived,
       p.language,
       p.visibility,
       p.last_commit_sha,
       wc.name AS credential_name,
       wc.token_hint AS credential_hint,
       latest.id AS latest_scan_id,
       latest.status AS latest_status,
       latest.grade AS latest_grade,
       latest.score AS latest_score,
       (SELECT COUNT(*)::int FROM scans s2 WHERE s2.project_id = p.id) AS total_scans
     FROM projects p
     LEFT JOIN workspace_credentials wc ON wc.id = p.credential_id
     LEFT JOIN LATERAL (
       SELECT id, status, grade, score
       FROM scans
       WHERE project_id = p.id
       ORDER BY created_at DESC
       LIMIT 1
     ) latest ON TRUE
     WHERE p.workspace_id = $1
     ORDER BY p.created_at DESC\`,
    [workspaceId],
  );
  return res.rows;
}
`;
      expect(
        analyzeOomMemory(makeContext(badLongSql, 'src/api/repos/route.ts', 'typescript')).some(
          f => f.ruleId === 'OPS-OOM-001',
        ),
      ).toBe(true);

      const safePagedSql = badLongSql.replace(
        'ORDER BY p.created_at DESC`',
        'ORDER BY p.created_at DESC\n     LIMIT $2 OFFSET $3`',
      );
      expect(
        analyzeOomMemory(makeContext(safePagedSql, 'src/api/repos/route.ts', 'typescript')).filter(
          f => f.ruleId === 'OPS-OOM-001',
        ).length,
      ).toBe(0);

      const safeGroupedSql = `
async function countStats(client, scanIds) {
  return client.query(\`
    SELECT scan_id, COUNT(*) FILTER (WHERE severity = 'critical')::int AS critical_count
    FROM findings
    WHERE scan_id = ANY($1::uuid[])
    GROUP BY scan_id
  \`, [scanIds]);
}
`;
      expect(
        analyzeOomMemory(makeContext(safeGroupedSql, 'src/api/findings/route.ts', 'typescript')).filter(
          f => f.ruleId === 'OPS-OOM-001',
        ).length,
      ).toBe(0);
    });

    it('flags multiple inline correlated aggregate subqueries (SQL N+1) while allowing CTE GROUP BY + LEFT JOIN (OPS-PERF-005)', () => {
      const badCorrelated = `
async function listScans(client, workspaceId) {
  return client.query(
    \`SELECT
       s.id,
       s.status,
       (SELECT COUNT(*)::int FROM findings f WHERE f.scan_id = s.id AND f.severity = 'critical') AS critical_count,
       (SELECT COUNT(*)::int FROM findings f WHERE f.scan_id = s.id AND f.severity = 'high') AS high_count,
       (SELECT COUNT(*)::int FROM findings f WHERE f.scan_id = s.id AND f.status = 'open') AS open_count
     FROM scans s
     WHERE s.workspace_id = $1
     ORDER BY s.created_at DESC
     LIMIT 50\`,
    [workspaceId],
  );
}
`;
      const findings = analyzeOpsPerformance(
        makeContext(badCorrelated, 'src/api/scans/route.ts', 'typescript'),
      );
      const perf005 = findings.filter(f => f.ruleId === 'OPS-PERF-005');
      expect(perf005.length).toBe(1);
      expect(perf005[0].severity).toBe('medium');

      const safeCte = `
async function listScansSafe(client, workspaceId) {
  return client.query(
    \`WITH paged_scans AS (
       SELECT id, status FROM scans WHERE workspace_id = $1 ORDER BY created_at DESC LIMIT $2 OFFSET $3
     ),
     finding_counts AS (
       SELECT scan_id, COUNT(*) FILTER (WHERE severity = 'critical')::int AS critical_count
       FROM findings WHERE scan_id IN (SELECT id FROM paged_scans) GROUP BY scan_id
     )
     SELECT p.*, COALESCE(fc.critical_count, 0) AS critical_count
     FROM paged_scans p LEFT JOIN finding_counts fc ON fc.scan_id = p.id\`,
    [workspaceId, 25, 0],
  );
}
`;
      expect(
        analyzeOpsPerformance(makeContext(safeCte, 'src/api/scans/route.ts', 'typescript')).some(
          f => f.ruleId === 'OPS-PERF-005',
        ),
      ).toBe(false);
    });
  });
});
