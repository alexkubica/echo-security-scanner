import { describe, expect, it } from 'vitest';
import { retryable } from '../src/worker/scan-job.js';

describe('scan retry classification', () => {
  it.each([
    ['Registry HTTP 503: unavailable', true],
    ['unexpected status code 502 Bad Gateway', true],
    ['429 Too Many Requests', true],
    ['Trivy scan timed out', true],
    ['manifest unknown for image@sha256:abc500def429abc', false],
    ['Image not found', false],
    ['Unexpected token in JSON report', false],
  ])('classifies %s', (message, expected) => {
    expect(retryable(new Error(message))).toBe(expected);
  });

  it('retries a database deadlock but not invalid data', () => {
    expect(
      retryable(Object.assign(new Error('deadlock'), { code: '40P01' })),
    ).toBe(true);
    expect(
      retryable(Object.assign(new Error('duplicate'), { code: '23505' })),
    ).toBe(false);
  });
});
