import { describe, it, expect } from 'vitest';
import { analyzeOomMemory } from '../../src/scanners/ops/analyzers/oom-memory.js';
import { analyzeTimeoutResilience } from '../../src/scanners/ops/analyzers/timeout-resilience.js';
import { analyzeResourceLeaks } from '../../src/scanners/ops/analyzers/resource-leaks.js';
import { analyzeOpsPerformance } from '../../src/scanners/ops/analyzers/performance-ops.js';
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
});
