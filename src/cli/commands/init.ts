import { Command } from 'commander';
import { writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import yaml from 'js-yaml';
import { consola } from 'consola';
import { DEFAULT_CONFIG } from '../../config/defaults.js';

/**
 * Create the 'init' command
 * Usage: sastops init
 */
export function createInitCommand(): Command {
  const init = new Command('init');

  init
    .description('Initialize a .sastops.yml configuration file in the current directory')
    .option('--preset <name>', 'Use a preset: node-api, python-web, java-spring, minimal')
    .option('--format <format>', 'Config file format: yml, json', 'yml')
    .action(async (options: Record<string, string | undefined>) => {
      try {
        const config = {
          version: '1.0',
          scanners: {
            security: {
              enabled: true,
              severity: ['critical', 'high', 'medium', 'low'],
            },
            quality: {
              enabled: false,
              thresholds: {
                maxComplexity: 15,
                maxFileLength: 500,
                maxFunctionLength: 50,
              },
            },
            cve: {
              enabled: false,
              sources: ['osv'],
            },
            ops: {
              enabled: true,
              severity: ['critical', 'high', 'medium', 'low'],
            },
          },
          rules: {
            include: ['*'],
            exclude: [],
            custom: [],
          },
          paths: {
            include: ['**/*'],
            exclude: [
              'node_modules/',
              'vendor/',
              'dist/',
              'build/',
              '.git/',
              'storage/',
              'bootstrap/cache/',
              'public/build/',
              'assets/',
              '**/node_modules/**',
              '**/vendor/**',
              '**/dist/**',
              '**/build/**',
              '**/.git/**',
              '**/storage/**',
              '**/bootstrap/cache/**',
              '**/public/build/**',
              '**/assets/**',
            ],
          },
          output: {
            format: 'console',
          },
          ai: {
            enabled: false,
          },
        };

        const format = options.format || 'yml';
        const fileName = format === 'json' ? '.sastops.json' : '.sastops.yml';
        const filePath = resolve(process.cwd(), fileName);

        let content: string;
        if (format === 'json') {
          content = JSON.stringify(config, null, 2);
        } else {
          content = '# SastOps Configuration\n# https://github.com/maiductuan/code-security-scanner\n\n'
            + yaml.dump(config, { indent: 2, lineWidth: 100, quotingType: '"' });
        }

        writeFileSync(filePath, content, 'utf-8');
        consola.success(`Created ${fileName}`);
        consola.info('Customize the configuration and run: sastops scan');
      } catch (error) {
        consola.error('Init failed:', error);
        process.exitCode = 1;
      }
    });

  return init;
}
