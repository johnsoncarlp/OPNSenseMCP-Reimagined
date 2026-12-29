// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// Jest, ESM + TypeScript. Tests are transpiled by ts-jest (no type check;
// `npm run build` type-checks src). Run through `npm test`, which sets
// NODE_OPTIONS=--experimental-vm-modules for Jest's ESM support.
/** @type {import('jest').Config} */
export default {
  testEnvironment: 'node',
  testMatch: ['<rootDir>/tests/**/*.test.ts'],
  // A test without an assertion fails.
  setupFilesAfterEnv: ['<rootDir>/tests/helpers/must-assert.mjs'],
  extensionsToTreatAsEsm: ['.ts'],
  // Sources import siblings as './x.js'; resolve those to the .ts files.
  moduleNameMapper: { '^(\\.{1,2}/.*)\\.js$': '$1' },
  transform: {
    '^.+\\.ts$': ['ts-jest', { useESM: true, isolatedModules: true, tsconfig: { module: 'ES2022', target: 'ES2022', moduleResolution: 'bundler', allowJs: false, sourceMap: true } }],
  },
  coverageProvider: 'v8',
  collectCoverageFrom: ['src/**/*.ts'],
  coverageReporters: ['text', 'json', 'html'],
  // With --coverage, as CI runs it, less than this fails. Branches were at 80.9% when this was added: to go up to 85 (#282).
  coverageThreshold: { global: { statements: 85, branches: 80, functions: 85, lines: 85 } },
};
