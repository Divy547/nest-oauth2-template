import { setupE2E } from './setup';

jest.setTimeout(30000);

beforeAll(async () => {
  await setupE2E();
}, 30000);
