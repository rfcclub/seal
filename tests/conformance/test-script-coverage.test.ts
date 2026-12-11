// The `test` script is what CI runs. A test file it does not reach is never run,
// so a change can land with tests that look added but were never executed
// (issue #9, item 4). The toolchain types must also match what bun.lock holds,
// so a fresh install builds the same declarations (issue #9, item 5).
import { describe, expect, test } from 'bun:test';
import { readFileSync, readdirSync } from 'node:fs';
import { join, relative } from 'node:path';

const ROOT = join(import.meta.dir, '..', '..');
const pkg = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8')) as {
  scripts: Record<string, string>;
  devDependencies: Record<string, string>;
};

/** Path filters given to `bun test` in the `test` script. */
function scriptFilters(): string[] {
  const script = pkg.scripts.test.trim();
  const words = script.split(/\s+/);
  expect(words.slice(0, 2)).toEqual(['bun', 'test']);
  return words.slice(2).filter((w) => !w.startsWith('-'));
}

/** Bun runs a test file when its path contains one of the filters. */
function covered(file: string, filters: string[]): boolean {
  if (filters.length === 0) return true;
  return filters.some((f) => file.includes(f.replace(/^\.\//, '')));
}

// Bun finds test files named *.test.*, *_test.*, *.spec.* and *_spec.* in any
// folder except node_modules. dist/ and test-fixtures/ at the root are left out
// because the script's filters never reach them; a fixture folder deeper down
// (for example tests/x/test-fixtures/) is reached and counts like any other folder.
const TEST_FILE = /[._](test|spec)\.[cm]?[jt]sx?$/;
const ROOT_SKIP = new Set(['dist', 'test-fixtures']);

function isTestFile(path: string): boolean {
  return TEST_FILE.test(path.split('/').pop() ?? '');
}

function testFiles(dir: string = ROOT, out: string[] = []): string[] {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (entry.name === 'node_modules' || entry.name.startsWith('.')) continue;
      if (dir === ROOT && ROOT_SKIP.has(entry.name)) continue;
      testFiles(join(dir, entry.name), out);
    } else if (isTestFile(entry.name)) {
      out.push(relative(ROOT, join(dir, entry.name)).split('\\').join('/'));
    }
  }
  return out;
}

function lockedVersion(name: string): string | undefined {
  const lock = readFileSync(join(ROOT, 'bun.lock'), 'utf8');
  const m = lock.match(new RegExp(`^\\s*"${name.replace('/', '\\/')}": \\["${name.replace('/', '\\/')}@([^"]+)"`, 'm'));
  return m?.[1];
}

describe('test script reaches every test file', () => {
  test('every test file in the repository is run by the test script', () => {
    const filters = scriptFilters();
    const missed = testFiles(ROOT).filter((f) => !covered(f, filters));
    expect(missed).toEqual([]);
  });

  test('a test file added in a new folder is run without editing the script', () => {
    const filters = scriptFilters();
    for (const probe of [
      'tests/new-area/example.test.ts',
      'tests/new-area/example_test.ts',
      'tests/new-area/example_spec.ts',
      'tests/example.test.ts',
      'tests/new-area/test-fixtures/example.test.ts',
      'src/new-area/__tests__/example.test.ts',
    ]) {
      expect(isTestFile(probe)).toBe(true);
      expect({ probe, covered: covered(probe, filters) }).toEqual({ probe, covered: true });
    }
  });

  test('a test file in a new top-level folder is one the inventory would report as missed', () => {
    // Negative control: the script does not reach a new top-level folder, and
    // the first check above would fail on such a file instead of skipping it.
    const filters = scriptFilters();
    expect(isTestFile('newpkg/example_test.ts')).toBe(true);
    expect(covered('newpkg/example_test.ts', filters)).toBe(false);
  });

  test('the script does not reach the root fixtures folder', () => {
    const filters = scriptFilters();
    expect(filters.length).toBeGreaterThan(0);
    expect(covered('test-fixtures/example.test.ts', filters)).toBe(false);
  });
});

describe('toolchain matches the lockfile', () => {
  for (const name of ['bun-types', 'typescript']) {
    test(`${name} is pinned to the version in bun.lock`, () => {
      const locked = lockedVersion(name);
      expect(locked).toBeDefined();
      expect(pkg.devDependencies[name]).toBe(locked);
    });
  }
});
