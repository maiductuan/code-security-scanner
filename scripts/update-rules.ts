import { readFileSync, existsSync } from 'node:fs';
import { resolve } from 'node:path';
import yaml from 'js-yaml';
import { RuleFileSchema } from '../src/config/schema.js';

const BUILTIN_RULE_FILES = [
  'rules/built-in/security.yml',
  'rules/built-in/quality.yml',
  'rules/built-in/operations.yml',
];

const ALLOWED_SEVERITIES = new Set(['critical', 'high', 'medium', 'low']);

function validateBuiltInRules(): void {
  const seenIds = new Map<string, string>();
  const categoryCounts = new Map<string, number>();
  const languageSet = new Set<string>();
  const errors: string[] = [];
  let totalRules = 0;

  console.log('Validating DeepScan built-in rulesets...\n');

  for (const relPath of BUILTIN_RULE_FILES) {
    const absPath = resolve(process.cwd(), relPath);
    if (!existsSync(absPath)) {
      errors.push(`Missing built-in rule file: ${relPath}`);
      continue;
    }

    let parsedRaw: unknown;
    try {
      const content = readFileSync(absPath, 'utf-8');
      parsedRaw = yaml.load(content);
    } catch (err) {
      errors.push(`YAML parse error in ${relPath}: ${err instanceof Error ? err.message : String(err)}`);
      continue;
    }

    const result = RuleFileSchema.safeParse(parsedRaw);
    if (!result.success) {
      errors.push(`Schema validation failed in ${relPath}: ${result.error.message}`);
      continue;
    }

    const fileRules = result.data.rules;
    console.log(`  ✔ ${relPath}: ${fileRules.length} rules validated`);

    for (const rule of fileRules) {
      totalRules++;

      if (seenIds.has(rule.id)) {
        errors.push(`Duplicate rule ID "${rule.id}" in ${relPath} (already defined in ${seenIds.get(rule.id)})`);
      } else {
        seenIds.set(rule.id, relPath);
      }

      if (!ALLOWED_SEVERITIES.has(rule.severity)) {
        errors.push(`Invalid severity "${rule.severity}" in rule "${rule.id}" (${relPath})`);
      }

      for (const pat of rule.patterns) {
        if (pat.regex) {
          try {
            new RegExp(pat.regex, pat.regexFlags ?? 'gi');
          } catch (regexErr) {
            errors.push(
              `Invalid regex in rule "${rule.id}" (${relPath}): ${regexErr instanceof Error ? regexErr.message : String(regexErr)}`,
            );
          }
        }
      }

      categoryCounts.set(rule.category, (categoryCounts.get(rule.category) ?? 0) + 1);
      for (const lang of rule.languages) {
        languageSet.add(lang);
      }
    }
  }

  console.log('\nSummary by Category:');
  for (const [cat, count] of Array.from(categoryCounts.entries()).sort((a, b) => a[0].localeCompare(b[0]))) {
    console.log(`  - ${cat.padEnd(22)} ${count}`);
  }

  console.log(`\nTotal Built-in Rules: ${totalRules}`);
  console.log(`Declared Rule Languages: ${Array.from(languageSet).sort().join(', ')}`);

  if (errors.length > 0) {
    console.error('\nValidation Errors:');
    for (const err of errors) {
      console.error(`  ✖ ${err}`);
    }
    process.exit(1);
  }

  console.log('\nAll DeepScan built-in rules passed validation.');
}

validateBuiltInRules();
