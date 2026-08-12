import { GenericContainer } from 'testcontainers';
import { execSync } from 'child_process';

const POSTGRES_PORT = 5432;
const REDIS_PORT = 6379;

export const runTestContainers = async () => {
  const postgres = await new GenericContainer('postgres:17.5-alpine')
    .withEnvironment({
      POSTGRES_USER: 'test',
      POSTGRES_PASSWORD: 'test',
      POSTGRES_DB: 'testdb',
    })
    .withExposedPorts(POSTGRES_PORT)
    .start();

  const redis = await new GenericContainer('redis:8.0.3-alpine')
    .withExposedPorts(REDIS_PORT)
    .withCommand(['redis-server', '--requirepass', 'test'])
    .start();

  const pgHost = postgres.getHost();
  const pgPort = postgres.getMappedPort(POSTGRES_PORT).toString();
  process.env.DATABASE_HOST = pgHost;
  process.env.DATABASE_PORT = pgPort;
  process.env.DATABASE_USER = 'test';
  process.env.DATABASE_PASSWORD = 'test';
  process.env.DATABASE_NAME = 'testdb';
  process.env.DATABASE_URL = `postgresql://test:test@${pgHost}:${pgPort}/testdb?schema=public`;

  process.env.REDIS_HOST = redis.getHost();
  process.env.REDIS_PORT = redis.getMappedPort(REDIS_PORT).toString();
  process.env.REDIS_PASSWORD = 'test';
  process.env.JWT_SECRET = process.env.JWT_SECRET || 'testsecret';
  process.env.THROTTLER_LIMIT = '1000';
  process.env.THROTTLER_STRICT_LIMIT = '1000';

  process.env.GOOGLE_CLIENT_ID =
    process.env.GOOGLE_CLIENT_ID || 'mock-google-client-id';
  process.env.GOOGLE_CLIENT_SECRET =
    process.env.GOOGLE_CLIENT_SECRET || 'mock-google-client-secret';
  process.env.GOOGLE_CALLBACK_URL =
    process.env.GOOGLE_CALLBACK_URL ||
    'http://localhost:3000/auth/google/redirect';
  process.env.GITHUB_CLIENT_ID =
    process.env.GITHUB_CLIENT_ID || 'mock-github-client-id';
  process.env.GITHUB_CLIENT_SECRET =
    process.env.GITHUB_CLIENT_SECRET || 'mock-github-client-secret';
  process.env.GITHUB_CALLBACK_URL =
    process.env.GITHUB_CALLBACK_URL ||
    'http://localhost:3000/auth/github/redirect';

  execSync('npx prisma db push', {
    env: process.env,
    stdio: 'inherit',
  });

  return { postgres, redis };
};
