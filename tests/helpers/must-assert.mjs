// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// Runs before every test file (jest.config): a test that reaches its end
// without a single expect() fails, instead of passing without a check.
import { beforeEach, expect } from '@jest/globals';

beforeEach(() => { expect.hasAssertions(); });
