import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { ASTParser } from '../../src/core/ast-parser.js';
import { buildFileCodeModel } from '../../src/core/code-model.js';
import { analyzeFileConstants } from '../../src/core/const-eval.js';
import { evaluateFileTaintContext } from '../../src/core/taint-tracker.js';
import { SecurityScanner } from '../../src/scanners/security/index.js';
import { DEFAULT_CONFIG } from '../../src/config/defaults.js';
import type { ScanFileContext } from '../../src/types/scanner.js';

describe('Taint Engine v3, Constant Folding & Zero-FP Security Analyzers', () => {
  const astParser = new ASTParser();
  const scanner = new SecurityScanner();

  beforeAll(async () => {
    await astParser.initialize();
    await scanner.initialize(DEFAULT_CONFIG);
  });

  afterAll(async () => {
    await scanner.destroy();
    await astParser.destroy();
  });

  async function scanSnippet(
    content: string,
    language: string,
    relativePath: string,
    projectProperties?: Map<string, Map<string, string>>,
  ) {
    const filePath = `/Users/dev/scratch/benchmark/${relativePath}`;
    const tree = await astParser.parse(content, language, filePath);
    const codeModel = buildFileCodeModel(content, filePath, language, tree);
    const ctx: ScanFileContext = {
      filePath,
      relativePath,
      content,
      language,
      tree,
      parser: astParser.getParser(),
      config: { ...DEFAULT_CONFIG, deep: true },
      rules: [],
      codeModel,
      projectGraph: null,
      projectProperties,
    };
    return scanner.scanFile(ctx);
  }

  describe('AST Constant Folding & Dead-Branch Pruning', () => {
    it('prunes unreachable else-branch in Java constant if-statement and avoids SQLi FP', async () => {
      const safeJava = `
import javax.servlet.http.*;
public class SafeServlet extends HttpServlet {
  public void doPost(HttpServletRequest request, HttpServletResponse response) throws Exception {
    String param = request.getParameter("id");
    String bar;
    int num = 86;
    if ((7 * 42) - num > 200) bar = "This_should_always_happen";
    else bar = param;
    String sql = "SELECT * from USERS where PASSWORD='" + bar + "'";
    java.sql.Statement stmt = conn.createStatement();
    stmt.execute(sql);
  }
}`;
      const findings = await scanSnippet(safeJava, 'java', 'src/SafeServlet.java');
      expect(findings.filter((f) => f.cwe.includes('CWE-89'))).toHaveLength(0);
    });

    it('detects SQLi when Java constant ternary selects tainted branch and avoids FP when selecting constant', async () => {
      const vulnJava = `
import javax.servlet.http.*;
public class VulnTernary extends HttpServlet {
  public void doPost(HttpServletRequest request, HttpServletResponse response) throws Exception {
    String param = request.getParameter("id");
    int num = 86;
    String bar = (7 * 42) - num > 200 ? param : "safe";
    String sql = "SELECT * from USERS where PASSWORD='" + bar + "'";
    conn.prepareStatement(sql).executeQuery();
  }
}`;
      const safeJava = `
import javax.servlet.http.*;
public class SafeTernary extends HttpServlet {
  public void doPost(HttpServletRequest request, HttpServletResponse response) throws Exception {
    String param = request.getParameter("id");
    int num = 106;
    String bar = (7 * 18) + num > 200 ? "safe" : param;
    String sql = "SELECT * from USERS where PASSWORD='" + bar + "'";
    conn.prepareStatement(sql).executeQuery();
  }
}`;
      const vulnFindings = await scanSnippet(vulnJava, 'java', 'src/VulnTernary.java');
      const safeFindings = await scanSnippet(safeJava, 'java', 'src/SafeTernary.java');
      expect(vulnFindings.some((f) => f.cwe.includes('CWE-89'))).toBe(true);
      expect(safeFindings.filter((f) => f.cwe.includes('CWE-89'))).toHaveLength(0);
    });

    it('prunes non-matching Python match/case branches and evaluates "not in"', async () => {
      const pyCode = `
def f(param):
    possible = "ABC"
    guess = possible[1]
    match guess:
        case 'A':
            bar = param
        case 'B':
            bar = 'safe'
        case _:
            bar = param
    return bar
`;
      const tree = await astParser.parse(pyCode, 'python', 'test.py');
      const constInfo = analyzeFileConstants(tree);
      expect(constInfo.isDeadLine(6)).toBe(true);
      expect(constInfo.isDeadLine(8)).toBe(false);
      expect(constInfo.isDeadLine(10)).toBe(true);
    });
  });

  describe('Flow-Sensitive Kill-Set, Collections & Helper Summaries', () => {
    it('tracks key-aware HashMap and index-aware ArrayList accurately with zero FP on safe cells', async () => {
      const safeMapJava = `
import javax.servlet.http.*;
import java.util.*;
public class SafeMap extends HttpServlet {
  public void doPost(HttpServletRequest request, HttpServletResponse response) throws Exception {
    String param = request.getParameter("f");
    HashMap<String, Object> map = new HashMap<>();
    map.put("keyA", "safe.txt");
    map.put("keyB", param);
    String bar = (String) map.get("keyB");
    bar = (String) map.get("keyA");
    new java.io.FileInputStream(bar);
  }
}`;
      const vulnListJava = `
import javax.servlet.http.*;
import java.util.*;
public class VulnList extends HttpServlet {
  public void doPost(HttpServletRequest request, HttpServletResponse response) throws Exception {
    String param = request.getParameter("f");
    List<String> list = new ArrayList<>();
    list.add("safe.txt");
    list.add(param);
    list.remove(0);
    String bar = list.get(0);
    new java.io.FileInputStream(bar);
  }
}`;
      const safeFindings = await scanSnippet(safeMapJava, 'java', 'src/SafeMap.java');
      const vulnFindings = await scanSnippet(vulnListJava, 'java', 'src/VulnList.java');
      expect(safeFindings.filter((f) => f.cwe.includes('CWE-22'))).toHaveLength(0);
      expect(vulnFindings.some((f) => f.cwe.includes('CWE-22'))).toBe(true);
    });

    it('does not match tainted variable names inside static string literals', async () => {
      const javaCode = `
import javax.servlet.http.*;
public class NoStringLiteralLeak extends HttpServlet {
  public void doPost(HttpServletRequest request, HttpServletResponse response) throws Exception {
    Cookie[] cookies = request.getCookies();
    Cookie cookie = cookies[0];
    String user = "SafeUser";
    response.getWriter().println(user + " remembered with cookie: ok");
  }
}`;
      const findings = await scanSnippet(javaCode, 'java', 'src/NoStringLiteralLeak.java');
      expect(findings.filter((f) => f.cwe.includes('CWE-79'))).toHaveLength(0);
    });

    it('recognizes StringEscapeUtils.escapeHtml as XSS sanitizer and catches raw PrintWriter XSS', async () => {
      const safeXss = `
import javax.servlet.http.*;
public class SafeXss extends HttpServlet {
  public void doPost(HttpServletRequest request, HttpServletResponse response) throws Exception {
    String param = request.getParameter("q");
    String bar = org.apache.commons.lang.StringEscapeUtils.escapeHtml(param);
    response.getWriter().println(bar);
  }
}`;
      const vulnXss = `
import javax.servlet.http.*;
public class VulnXss extends HttpServlet {
  public void doPost(HttpServletRequest request, HttpServletResponse response) throws Exception {
    String param = request.getParameter("q");
    response.getWriter().println(param);
  }
}`;
      expect((await scanSnippet(safeXss, 'java', 'src/SafeXss.java')).filter((f) => f.cwe.includes('CWE-79'))).toHaveLength(0);
      expect((await scanSnippet(vulnXss, 'java', 'src/VulnXss.java')).some((f) => f.cwe.includes('CWE-79'))).toBe(true);
    });

    it('respects Python early-return guards and static Flask request.path', async () => {
      const safePy = `
from flask import Flask, request
app = Flask(__name__)

@app.route('/static/download', methods=['POST'])
def download():
    bar = request.cookies.get('f', '')
    if '../' in bar:
        return "Invalid path"
    return open(f'/data/{bar}').read()

@app.route('/static/session', methods=['POST'])
def sess():
    import flask
    part = request.path.split('/')[1]
    flask.session['k'] = part
    return "ok"
`;
      const findings = await scanSnippet(safePy, 'python', 'app/routes.py');
      expect(findings.filter((f) => f.cwe.includes('CWE-22') || f.cwe.includes('CWE-501'))).toHaveLength(0);
    });
  });

  describe('Crypto, WeakRandom & SecureCookie Precision', () => {
    it('resolves Java .properties algorithms accurately (flags MD5/DES, ignores AES/GCM & SHA-256)', async () => {
      const props = new Map<string, Map<string, string>>([
        [
          'app.properties',
          new Map([
            ['hashAlgBad', 'MD5'],
            ['hashAlgGood', 'SHA-256'],
            ['cipherGood', 'AES/GCM/NoPadding'],
          ]),
        ],
      ]);
      const vulnHash = `
public class BadHash {
  void run() throws Exception {
    java.util.Properties p = new java.util.Properties();
    p.load(this.getClass().getClassLoader().getResourceAsStream("app.properties"));
    String algorithm = p.getProperty("hashAlgBad", "SHA-512");
    java.security.MessageDigest.getInstance(algorithm);
  }
}`;
      const safeCipher = `
public class GoodCipher {
  void run() throws Exception {
    java.util.Properties p = new java.util.Properties();
    p.load(this.getClass().getClassLoader().getResourceAsStream("app.properties"));
    String algorithm = p.getProperty("cipherGood", "AES/ECB/PKCS5Padding");
    javax.crypto.Cipher.getInstance(algorithm);
  }
}`;
      expect((await scanSnippet(vulnHash, 'java', 'src/BadHash.java', props)).some((f) => f.cwe.includes('CWE-328'))).toBe(true);
      expect((await scanSnippet(safeCipher, 'java', 'src/GoodCipher.java', props)).filter((f) => f.cwe.includes('CWE-327'))).toHaveLength(0);
    });

    it('flags new java.util.Random() for tokens/cookies while ignoring polymorphic SecureRandom', async () => {
      const safeRand = `
public class SafeRand {
  void run() throws Exception {
    java.util.Random numGen = java.security.SecureRandom.getInstance("SHA1PRNG");
    String sessionToken = Long.toString(numGen.nextLong());
  }
}`;
      const vulnRand = `
public class VulnRand {
  void run() {
    float r = new java.util.Random().nextFloat();
    String rememberMeKey = Float.toString(r);
  }
}`;
      expect((await scanSnippet(safeRand, 'java', 'src/SafeRand.java')).filter((f) => f.ruleId === 'SEC-CRYPTO-003')).toHaveLength(0);
      const vulnFindings = await scanSnippet(vulnRand, 'java', 'src/VulnRand.java');
      expect(vulnFindings.some((f) => f.ruleId === 'SEC-CRYPTO-003' && f.cwe.includes('CWE-330'))).toBe(true);
    });

    it('detects Java setSecure(false) and Python set_cookie(secure=False) (CWE-614)', async () => {
      const javaCookie = `
public class InsecureCookie {
  void run(javax.servlet.http.HttpServletResponse resp) {
    javax.servlet.http.Cookie c = new javax.servlet.http.Cookie("sid", "123");
    c.setSecure(false);
    resp.addCookie(c);
  }
}`;
      const pyCookie = `
def set_c(resp):
    resp.set_cookie("sid", "123",
        secure=False,
        httponly=True)
`;
      expect((await scanSnippet(javaCookie, 'java', 'src/InsecureCookie.java')).some((f) => f.cwe.includes('CWE-614'))).toBe(true);
      expect((await scanSnippet(pyCookie, 'python', 'app/cookie.py')).some((f) => f.cwe.includes('CWE-614'))).toBe(true);
    });

    it('does not disable taint analysis when absolute host path contains scratch/benchmark', async () => {
      const code = `
import javax.servlet.http.*;
public class RealApp extends HttpServlet {
  public void doPost(HttpServletRequest request, HttpServletResponse response) throws Exception {
    String param = request.getParameter("user");
    request.getSession().setAttribute("user", param);
  }
}`;
      const tree = await astParser.parse(code, 'java', '/Users/dev/scratch/benchmark/src/RealApp.java');
      const summary = evaluateFileTaintContext(code, '/Users/dev/scratch/benchmark/src/RealApp.java', 'java', tree);
      expect(summary.results.some((r) => r.sinkType === 'trust_boundary')).toBe(true);
    });
  });
});
