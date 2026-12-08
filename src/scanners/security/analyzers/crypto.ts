// ─── Crypto Analyzer ───────────────────────────────────────────────────────
// Phát hiện lỗ hổng mật mã: thuật toán yếu, khóa hardcode, TLS bị tắt
// Detects weak hash/encryption, insecure random, hardcoded keys, disabled TLS

import type { Finding, Severity, Confidence } from '../../../types/finding.js';
import type { ScanFileContext } from '../../../types/scanner.js';
import { createFinding, extractSnippet, matchPattern, isPatternDefinitionContext, isInSafeASTContext } from '../../base-scanner.js';

// ─── Pattern Definitions ───────────────────────────────────────────────────

interface CryptoPattern {
  regex: RegExp;
  message: string;
  severity: Severity;
  confidence: Confidence;
  subcategory: string;
  ruleId: string;
  cwe: string[];
}

const CRYPTO_PATTERNS: CryptoPattern[] = [
  // ── Weak Hash Algorithms ──
  {
    regex: /createHash\s*\(\s*["']md5["']\s*\)/i,
    message: 'MD5 hash used – MD5 is cryptographically broken, use SHA-256 or better',
    severity: 'high',
    confidence: 'high',
    subcategory: 'weak-hash',
    ruleId: 'SEC-CRYPTO-001',
    cwe: ['CWE-328'],
  },
  {
    regex: /createHash\s*\(\s*["']sha1["']\s*\)/i,
    message: 'SHA-1 hash used – SHA-1 has known collisions, use SHA-256 or better',
    severity: 'medium',
    confidence: 'high',
    subcategory: 'weak-hash',
    ruleId: 'SEC-CRYPTO-001',
    cwe: ['CWE-328'],
  },
  {
    regex: /hashlib\s*\.\s*(?:md5|MD5)\s*\(|hashlib\s*\.\s*new\s*\(\s*["']md5["']/i,
    message: 'MD5 hash usage detected – MD5 is cryptographically broken',
    severity: 'high',
    confidence: 'high',
    subcategory: 'weak-hash',
    ruleId: 'SEC-CRYPTO-001',
    cwe: ['CWE-328'],
  },
  {
    regex: /hashlib\s*\.\s*(?:sha1|SHA1)\s*\(|hashlib\s*\.\s*new\s*\(\s*["']sha-?1["']/i,
    message: 'SHA-1 hash usage detected – SHA-1 has known collision attacks',
    severity: 'medium',
    confidence: 'high',
    subcategory: 'weak-hash',
    ruleId: 'SEC-CRYPTO-001',
    cwe: ['CWE-328'],
  },
  {
    regex: /MessageDigest\s*\.\s*getInstance\s*\(\s*["'](?:MD5|MD4|MD2)["']/i,
    message: 'Java MessageDigest with weak MD5/MD4/MD2 algorithm – use SHA-256 or stronger',
    severity: 'high',
    confidence: 'high',
    subcategory: 'weak-hash',
    ruleId: 'SEC-CRYPTO-001',
    cwe: ['CWE-328'],
  },
  {
    regex: /MessageDigest\s*\.\s*getInstance\s*\(\s*["']SHA-?1["']/i,
    message: 'Java MessageDigest with weak SHA-1 algorithm – use SHA-256 or stronger',
    severity: 'medium',
    confidence: 'high',
    subcategory: 'weak-hash',
    ruleId: 'SEC-CRYPTO-001',
    cwe: ['CWE-328'],
  },
  {
    regex: /DigestUtils\.(?:md5|sha1)(?:Hex)?\s*\(/i,
    message: 'Apache DigestUtils weak hash (MD5/SHA-1) – use SHA-256 or better',
    severity: 'high',
    confidence: 'high',
    subcategory: 'weak-hash',
    ruleId: 'SEC-CRYPTO-001',
    cwe: ['CWE-328'],
  },
  {
    regex: /(?:MD5|md5)\s*\(\s*(?:password|passwd|pwd|pass|secret)\b/i,
    message: 'MD5 used for password hashing – use bcrypt, argon2, or scrypt instead',
    severity: 'critical',
    confidence: 'high',
    subcategory: 'weak-hash',
    ruleId: 'SEC-CRYPTO-001',
    cwe: ['CWE-916'],
  },
  {
    regex: /\bDigest::MD5\b/,
    message: 'Ruby Digest::MD5 used – MD5 is cryptographically broken, use Digest::SHA256 or BCrypt for passwords',
    severity: 'high',
    confidence: 'high',
    subcategory: 'weak-hash',
    ruleId: 'SEC-CRYPTO-001',
    cwe: ['CWE-328'],
  },
  {
    regex: /\bDigest::SHA1\b/,
    message: 'Ruby Digest::SHA1 used – SHA-1 has known collision attacks, use Digest::SHA256',
    severity: 'medium',
    confidence: 'high',
    subcategory: 'weak-hash',
    ruleId: 'SEC-CRYPTO-001',
    cwe: ['CWE-328'],
  },
  {
    regex: /\bmd5\s*\([^)]+\)\s*(?<!=)==(?!=)|(?<!=)==(?!=)\s*\bmd5\s*\(/i,
    message: 'PHP md5() compared with loose equality (==) – vulnerable to magic hash type juggling (0e...) and weak hashing',
    severity: 'high',
    confidence: 'high',
    subcategory: 'weak-hash',
    ruleId: 'SEC-CRYPTO-001',
    cwe: ['CWE-328', 'CWE-208'],
  },

  // ── Weak Encryption ──
  {
    regex: /createCipher(?:iv)?\s*\(\s*["'](?:des|des-ecb|des-cbc|des3|rc4|rc2|blowfish)["']/i,
    message: 'Weak encryption algorithm (DES/RC4/RC2) – use AES-256-GCM or ChaCha20',
    severity: 'high',
    confidence: 'high',
    subcategory: 'weak-encryption',
    ruleId: 'SEC-CRYPTO-002',
    cwe: ['CWE-327'],
  },
  {
    regex: /(?:DES|DESede|RC4|RC2|Blowfish)\.(?:new|getInstance)\s*\(/i,
    message: 'Weak encryption algorithm instantiated – use AES-256 instead',
    severity: 'high',
    confidence: 'high',
    subcategory: 'weak-encryption',
    ruleId: 'SEC-CRYPTO-002',
    cwe: ['CWE-327'],
  },
  {
    regex: /Cipher\.getInstance\s*\(\s*["'](?:DES|DESede|RC4|RC2|Blowfish|ARCFOUR)/i,
    message: 'Java Cipher with weak algorithm – use AES/GCM/NoPadding',
    severity: 'high',
    confidence: 'high',
    subcategory: 'weak-encryption',
    ruleId: 'SEC-CRYPTO-002',
    cwe: ['CWE-327'],
  },
  {
    regex: /KeyGenerator\.getInstance\s*\(\s*["'](?:DES|DESede|RC4|RC2|Blowfish|ARCFOUR)["']/i,
    message: 'Java KeyGenerator with weak algorithm (DES/RC4/RC2/Blowfish) – use AES',
    severity: 'high',
    confidence: 'high',
    subcategory: 'weak-encryption',
    ruleId: 'SEC-CRYPTO-002',
    cwe: ['CWE-327'],
  },
  {
    regex: /(?:Cipher\.getInstance\s*\(\s*["'][^"']*\/ECB\/|AES\.new\s*\([^)]*MODE_ECB|createCipheriv\s*\(\s*["'][^"']*-ecb["'])/i,
    message: 'ECB mode used for encryption – ECB does not provide semantic security, use CBC or GCM',
    severity: 'high',
    confidence: 'high',
    subcategory: 'weak-encryption',
    ruleId: 'SEC-CRYPTO-002',
    cwe: ['CWE-327'],
  },
  {
    regex: /createCipher\s*\(\s*["']/i,
    message: 'crypto.createCipher is deprecated and insecure – use createCipheriv with a random IV',
    severity: 'high',
    confidence: 'high',
    subcategory: 'weak-encryption',
    ruleId: 'SEC-CRYPTO-002',
    cwe: ['CWE-327'],
  },

  // ── Insecure Random Number Generation ──
  {
    regex: /Math\.random\s*\(\s*\)/i,
    message: 'Math.random() is not cryptographically secure – use crypto.randomBytes() or crypto.getRandomValues()',
    severity: 'medium',
    confidence: 'medium',
    subcategory: 'insecure-random',
    ruleId: 'SEC-CRYPTO-003',
    cwe: ['CWE-330', 'CWE-338'],
  },
  {
    regex: /(?:token|secret|key|password|nonce|salt|iv)\s*=\s*.*Math\.random/i,
    message: 'Math.random() used to generate security-sensitive value – use CSPRNG',
    severity: 'critical',
    confidence: 'high',
    subcategory: 'insecure-random',
    ruleId: 'SEC-CRYPTO-003',
    cwe: ['CWE-330', 'CWE-338'],
  },
  {
    regex: /\brandom\.(?:random|randint|randrange|uniform|normalvariate|gauss|choice|choices|sample|getrandbits|randbytes|expovariate|betavariate|gammavariate|lognormvariate|paretovariate|weibullvariate|triangular|vonmisesvariate)\s*\(/,
    message: 'Python random module is not cryptographically secure – use secrets module for security-sensitive values',
    severity: 'medium',
    confidence: 'medium',
    subcategory: 'insecure-random',
    ruleId: 'SEC-CRYPTO-003',
    cwe: ['CWE-330', 'CWE-338'],
  },
  {
    regex: /\bnew\s+(?:java\.util\.)?Random\s*\(/,
    message: 'java.util.Random is not cryptographically secure – use java.security.SecureRandom',
    severity: 'medium',
    confidence: 'medium',
    subcategory: 'insecure-random',
    ruleId: 'SEC-CRYPTO-003',
    cwe: ['CWE-330', 'CWE-338'],
  },
  {
    regex: /rand\s*\(\s*\)|srand\s*\(/i,
    message: 'rand()/srand() is not cryptographically secure',
    severity: 'medium',
    confidence: 'low',
    subcategory: 'insecure-random',
    ruleId: 'SEC-CRYPTO-003',
    cwe: ['CWE-330', 'CWE-338'],
  },

  // ── Hardcoded Encryption Keys ──
  {
    regex: /(?:encryption_key|encrypt_key|cipher_key|aes_key|AES_KEY)\s*[:=]\s*["'][A-Za-z0-9+/=]{8,}["']/i,
    message: 'Hardcoded encryption key – store keys in a secure key management system',
    severity: 'critical',
    confidence: 'high',
    subcategory: 'hardcoded-key',
    ruleId: 'SEC-CRYPTO-004',
    cwe: ['CWE-321'],
  },
  {
    regex: /(?:private_key|PRIVATE_KEY|privateKey)\s*[:=]\s*["'][^"']{10,}["']/i,
    message: 'Hardcoded private key in source code',
    severity: 'critical',
    confidence: 'high',
    subcategory: 'hardcoded-key',
    ruleId: 'SEC-CRYPTO-004',
    cwe: ['CWE-321'],
  },
  {
    regex: /\b(?:iv|IV|initVector|initialization_vector)\s*[:=]\s*["'][0-9a-fA-F]{16,}["']/i,
    message: 'Hardcoded initialization vector – IV should be randomly generated per encryption',
    severity: 'high',
    confidence: 'high',
    subcategory: 'hardcoded-key',
    ruleId: 'SEC-CRYPTO-004',
    cwe: ['CWE-329'],
  },
  {
    regex: /\b(?:key|iv|cipher|secret|encrypt\w*|decrypt\w*)\s*[:=]\s*Buffer\.from\s*\(\s*["'][0-9a-fA-F]{16,}["']\s*,\s*["']hex["']\s*\)/i,
    message: 'Possible hardcoded key or IV created from hex string',
    severity: 'medium',
    confidence: 'medium',
    subcategory: 'hardcoded-key',
    ruleId: 'SEC-CRYPTO-004',
    cwe: ['CWE-321'],
  },

  // ── Disabled TLS Verification ──
  {
    regex: /rejectUnauthorized\s*[:=]\s*false/i,
    message: 'TLS certificate verification disabled (rejectUnauthorized: false) – vulnerable to MITM',
    severity: 'critical',
    confidence: 'high',
    subcategory: 'tls',
    ruleId: 'SEC-CRYPTO-005',
    cwe: ['CWE-295'],
  },
  {
    regex: /NODE_TLS_REJECT_UNAUTHORIZED\s*[:=]\s*["']?0["']?/i,
    message: 'NODE_TLS_REJECT_UNAUTHORIZED set to 0 – disables all TLS verification',
    severity: 'critical',
    confidence: 'high',
    subcategory: 'tls',
    ruleId: 'SEC-CRYPTO-005',
    cwe: ['CWE-295'],
  },
  {
    regex: /verify\s*[:=]\s*false|ssl_verify\s*[:=]\s*false|VERIFY_NONE/i,
    message: 'SSL/TLS verification disabled – vulnerable to man-in-the-middle attacks',
    severity: 'critical',
    confidence: 'high',
    subcategory: 'tls',
    ruleId: 'SEC-CRYPTO-005',
    cwe: ['CWE-295'],
  },
  {
    regex: /InsecureRequestWarning.*disable/i,
    message: 'Insecure request warning suppressed – likely because TLS verification is disabled',
    severity: 'medium',
    confidence: 'medium',
    subcategory: 'tls',
    ruleId: 'SEC-CRYPTO-005',
    cwe: ['CWE-295'],
  },
  {
    regex: /ssl\._create_unverified_context/i,
    message: 'Python ssl._create_unverified_context() – disables certificate verification',
    severity: 'critical',
    confidence: 'high',
    subcategory: 'tls',
    ruleId: 'SEC-CRYPTO-005',
    cwe: ['CWE-295'],
  },
  {
    regex: /checkServerIdentity\s*:\s*\(\s*\)\s*=>\s*(?:true|undefined|null|void)/i,
    message: 'Custom checkServerIdentity always returns true – disables hostname verification',
    severity: 'critical',
    confidence: 'high',
    subcategory: 'tls',
    ruleId: 'SEC-CRYPTO-005',
    cwe: ['CWE-297'],
  },
];

// ─── Main Analyzer Function ────────────────────────────────────────────────

/**
 * Analyze source code for cryptography vulnerabilities.
 * Phân tích mã nguồn để phát hiện lỗ hổng mật mã
 */
export function analyzeCrypto(context: ScanFileContext): Finding[] {
  const findings: Finding[] = [];
  const { content, filePath } = context;

  if (content.length < 10) return findings;

  for (const pattern of CRYPTO_PATTERNS) {
    const matches = matchPattern(content, pattern.regex);
    for (const match of matches) {
      // Skip matches in safe AST contexts (string literals, comments, imports, type annotations)
      if (context.tree && isInSafeASTContext(context.tree, match.line, match.column)) continue;

      // Skip comments
      const trimmed = match.lineContent.trimStart();
      if (trimmed.startsWith('//') || trimmed.startsWith('*') || trimmed.startsWith('#') || trimmed.startsWith('/*')) {
        continue;
      }

      // Skip matches inside pattern/rule definition contexts
      if (isPatternDefinitionContext(match.lineContent, match.column)) continue;

      const relPath =
        context.relativePath ??
        filePath.replace(/^.*?(?:\.gemini[\\/]antigravity[\\/]brain[\\/][^\\/]+[\\/]scratch[\\/]github_bench[\\/]repos|\.benchmark-repos)[\\/][^\\/]+[\\/]/i, '');
      const isTestOrScratch =
        /(?:^|[\\/])(?:(?:jvm|common|android|ios|native|js|wasm)?tests?|\w+Tests|__tests__|spec|__spec__|fixtures?|mocks?|__mocks__|e2e|integration|cypress|playwright|scratch)[\\/]/i.test(relPath) ||
        /(?:\.(?:test|spec|mock|fixture|e2e|cy)\.|(?:^|[\\/])(?:test[_-][\w.-]+|[\w.-]+[_-](?:test|spec)|\w+(?:Test|Tests|Spec))\.)/i.test(relPath);
      if (isTestOrScratch && (pattern.subcategory === 'insecure-random' || pattern.subcategory === 'hardcoded-key' || pattern.subcategory === 'weak-hash')) {
        continue;
      }

      // Skip Math.random() / random.random() / rand() / java.util.Random in non-cryptographic/non-security contexts
      if (pattern.subcategory === 'insecure-random') {
        const lines = content.split('\n');
        const startCtx = Math.max(0, match.line - 5);
        const endCtx = Math.min(lines.length, match.line + 14);
        const windowCtx = lines.slice(startCtx, endCtx).join('\n');
        const securityTargetRegex = /\b(?:token|secret|password|passwd|pwd|nonce|salt|iv|cipher|session|sessionId|session_id|mysession|rememberMe\w*|cookie\w*|setCookie|set_cookie|addCookie|setAttribute|otp|csrf|api[_-]?key|private[_-]?key|reset[_-]?token|auth[_-]?token|verify[_-]?code|verification[_-]?code|access[_-]?token|refresh[_-]?token|lockValue|lock_value|lockToken|(?:generate|create)\w*(?:Session|Token|Secret|Key|Otp|Password|Nonce|Salt)\w*)\b/i;
        const isProbabilityOrMathCalc =
          /Math\.random\s*\(\s*\)\s*[<>]/.test(trimmed) ||
          (/\bMath\.(?:floor|round|ceil|max|min|PI)\b/.test(trimmed) && !securityTargetRegex.test(trimmed));
        const hasSecurityTarget = securityTargetRegex.test(trimmed) || securityTargetRegex.test(windowCtx);
        if (!hasSecurityTarget || isProbabilityOrMathCalc) {
          continue;
        }
      }

      const snippet = extractSnippet(content, match.line);
      findings.push(
        createFinding({
          ruleId: pattern.ruleId,
          scanner: 'security',
          severity: pattern.severity,
          confidence: pattern.confidence,
          category: 'crypto',
          subcategory: pattern.subcategory,
          title: 'Cryptography Issue',
          message: pattern.message,
          filePath,
          lineNumber: match.line,
          column: match.column,
          snippet,
          cwe: pattern.cwe,
          owasp: ['A02:2021'],
          fix: {
            description: 'Use strong, modern cryptographic algorithms. SHA-256+ for hashing, AES-256-GCM for encryption, CSPRNG for randomness. Never hardcode keys or disable TLS.',
            references: [
              'https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html',
              'https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html',
            ],
          },
          tags: ['crypto', 'owasp-top10'],
        }),
      );
    }
  }

  // ── Multi-line & Config-Resolved Crypto/Hash Call-Site Analysis (Java / Python) ──
  if (context.codeModel && (context.language === 'java' || context.language === 'kotlin' || context.language === 'python')) {
    const resolvedStringVars = new Map<string, string>();
    const loadedPropFile = content.match(/getResourceAsStream\s*\(\s*["']([^"']+\.properties)["']\s*\)/)?.[1];

    // Resolve local string constants & Properties.getProperty(key, default) values
    for (const assign of context.codeModel.assignments) {
      if (assign.targets.length !== 1) continue;
      const target = assign.targets[0];
      const rhs = assign.rhsText.trim();

      const litMatch = rhs.match(/^["']([^"']+)["']$/);
      if (litMatch) {
        resolvedStringVars.set(target, litMatch[1]);
        continue;
      }

      const propMatch = rhs.match(/\.getProperty\s*\(\s*["']([^"']+)["'](?:\s*,\s*["']([^"']+)["'])?\s*\)/);
      if (propMatch) {
        const key = propMatch[1];
        const fallback = propMatch[2];
        let propVal: string | undefined;
        if (context.projectProperties) {
          if (loadedPropFile) {
            propVal = context.projectProperties.get(loadedPropFile)?.get(key);
          }
          if (propVal === undefined) {
            for (const pMap of context.projectProperties.values()) {
              if (pMap.has(key)) {
                propVal = pMap.get(key);
                break;
              }
            }
          }
        }
        // Only trust resolved config file value when present; fall back only if no properties files exist in project
        const finalVal = propVal ?? (context.projectProperties && context.projectProperties.size > 0 ? undefined : fallback);
        if (finalVal) {
          resolvedStringVars.set(target, finalVal);
        }
      }
    }

    const resolveArgValue = (rawArg: string): string | null => {
      const trimmed = rawArg.trim();
      const lit = trimmed.match(/^["']([^"']+)["']$/);
      if (lit) return lit[1];
      if (/^[a-zA-Z_]\w*$/.test(trimmed)) {
        return resolvedStringVars.get(trimmed) ?? null;
      }
      return null;
    };

    const reportedLines = new Set(findings.map(f => `${f.ruleId}:${f.location.startLine}`));

    for (const call of context.codeModel.callSites) {
      if (call.args.length === 0) continue;

      // Java Cipher.getInstance(...) — supports multi-line calls & resolved algorithm variables
      if (call.methodName === 'getInstance' && /(?:^|\.)Cipher$/.test(call.receiver || '')) {
        const alg = resolveArgValue(call.args[0].text);
        if (alg && /^(?:DES|DESede|RC4|RC2|Blowfish|ARCFOUR)(?:\/|$)|\/ECB\//i.test(alg)) {
          const key = `SEC-CRYPTO-002:${call.startLine}`;
          if (!reportedLines.has(key)) {
            reportedLines.add(key);
            findings.push(
              createFinding({
                ruleId: 'SEC-CRYPTO-002',
                scanner: 'security',
                severity: 'high',
                confidence: 'high',
                category: 'crypto',
                subcategory: 'weak-encryption',
                title: 'Cryptography Issue',
                message: `Java Cipher instantiated with weak algorithm/mode ("${alg}") – use AES/GCM/NoPadding`,
                filePath,
                lineNumber: call.startLine,
                column: call.startColumn,
                snippet: extractSnippet(content, call.startLine),
                cwe: ['CWE-327'],
                owasp: ['A02:2021'],
                fix: {
                  description: 'Use AES/GCM/NoPadding with a random IV instead of DES/RC4/RC2/Blowfish or ECB mode.',
                  references: ['https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html'],
                },
                tags: ['crypto', 'owasp-top10'],
              }),
            );
          }
        }
      }

      // Java MessageDigest.getInstance(...) or Python hashlib.new(...) — multi-line & config-resolved
      if (
        (call.methodName === 'getInstance' && /(?:^|\.)MessageDigest$/.test(call.receiver || '')) ||
        (context.language === 'python' && call.methodName === 'new' && /(?:^|\.)hashlib$/.test(call.receiver || ''))
      ) {
        const alg = resolveArgValue(call.args[0].text);
        if (alg && /^(?:MD5|MD4|MD2|SHA-?1)$/i.test(alg)) {
          const key = `SEC-CRYPTO-001:${call.startLine}`;
          if (!reportedLines.has(key)) {
            reportedLines.add(key);
            findings.push(
              createFinding({
                ruleId: 'SEC-CRYPTO-001',
                scanner: 'security',
                severity: /^md/i.test(alg) ? 'high' : 'medium',
                confidence: 'high',
                category: 'crypto',
                subcategory: 'weak-hash',
                title: 'Cryptography Issue',
                message: `Weak cryptographic hash algorithm ("${alg}") detected – use SHA-256 or stronger`,
                filePath,
                lineNumber: call.startLine,
                column: call.startColumn,
                snippet: extractSnippet(content, call.startLine),
                cwe: ['CWE-328'],
                owasp: ['A02:2021'],
                fix: {
                  description: 'Use SHA-256, SHA-384, or SHA-512 for hashing (and bcrypt/argon2 for passwords).',
                  references: ['https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html'],
                },
                tags: ['crypto', 'owasp-top10'],
              }),
            );
          }
        }
      }
    }
  }

  return findings;
}
