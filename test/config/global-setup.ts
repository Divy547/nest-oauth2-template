import 'tsconfig-paths/register';
import { setupE2E } from './setup';

export default async function globalSetup() {
  await setupE2E();
}
