// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// ESLint flat config: the recommended JavaScript and typescript-eslint rules
// (no type-aware rules), for src/, tests/ and scripts/.
import js from '@eslint/js';
import tseslint from 'typescript-eslint';

export default tseslint.config(
  { ignores: ['dist/', 'coverage/', 'node_modules/'] },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  {
    rules: {
      // API payloads and responses are untyped JSON throughout; typing them is
      // its own piece of work, not a lint fix.
      '@typescript-eslint/no-explicit-any': 'off',
      // Rethrowing with { cause } changes error handling in many places; to be
      // done separately.
      'preserve-caught-error': 'off',
      // tsc (noUnusedLocals) already checks locals. Unused parameters and
      // caught errors are common in handlers and callbacks; destructuring to
      // drop fields ({ privkey, ...rest }) is intentional.
      '@typescript-eslint/no-unused-vars': ['error', {
        args: 'none', caughtErrors: 'none', ignoreRestSiblings: true, varsIgnorePattern: '^_',
      }],
    },
  },
);
