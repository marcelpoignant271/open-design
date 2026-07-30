import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { afterEach, describe, expect, it } from 'vitest';

import {
  ByokCredentialService,
  createPlatformByokSecretBackend,
} from '../../src/byok/credential-service.js';

const STAGE_TIMEOUT_MS = 15_000;

describe.runIf(process.platform === 'win32')('Windows DPAPI BYOK stage diagnostic', () => {
  const roots: string[] = [];

  afterEach(async () => {
    await Promise.all(
      roots.splice(0).map((root) => rm(root, { recursive: true, force: true })),
    );
  });

  it('reports the first DPAPI service stage that stops making progress', async () => {
    const dataDir = await mkdtemp(path.join(tmpdir(), 'od-byok-windows-diagnostic-'));
    roots.push(dataDir);
    const backend = createPlatformByokSecretBackend('win32', dataDir);
    const service = new ByokCredentialService({ dataDir, backend });
    const profileId = 'byok-windows-dpapi-diagnostic';
    const apiKey = 'windows-dpapi-diagnostic-secret';

    await diagnosticStage('status', () => service.status());
    await diagnosticStage('upsert', () => service.upsert({
      id: profileId,
      label: 'Windows DPAPI diagnostic',
      protocol: 'openai',
      baseUrl: 'https://api.openai.com/v1',
      model: 'gpt-5.4',
      apiKey,
    }));
    const resolved = await diagnosticStage('resolve', () => service.resolve(profileId));
    expect(resolved?.apiKey).toBe(apiKey);

    const metadata = await diagnosticStage('read-metadata', () => readFile(
      path.join(dataDir, 'byok', 'profiles.json'),
      'utf8',
    ));
    expect(metadata).not.toContain(apiKey);

    await diagnosticStage('delete', () => service.delete(profileId));
    await expect(
      diagnosticStage('resolve-after-delete', () => service.resolve(profileId)),
    ).resolves.toBeNull();
  });
});

async function diagnosticStage<T>(
  stage: string,
  operation: () => Promise<T>,
): Promise<T> {
  const startedAt = Date.now();
  console.info(`[windows-dpapi-diagnostic] ${stage}:start`);
  let timeout: NodeJS.Timeout | undefined;
  try {
    const value = await Promise.race([
      operation(),
      new Promise<never>((_resolve, reject) => {
        timeout = setTimeout(() => {
          reject(new Error(
            `[windows-dpapi-diagnostic] ${stage}:timeout after ${STAGE_TIMEOUT_MS}ms`,
          ));
        }, STAGE_TIMEOUT_MS);
      }),
    ]);
    console.info(
      `[windows-dpapi-diagnostic] ${stage}:success durationMs=${Date.now() - startedAt}`,
    );
    return value;
  } catch (error) {
    console.error(
      `[windows-dpapi-diagnostic] ${stage}:failure durationMs=${Date.now() - startedAt}`,
    );
    throw error;
  } finally {
    if (timeout) clearTimeout(timeout);
  }
}
