import { getApp, getRequest } from './config/setup';
import { AuthService } from '../src/auth/services/auth.service';
import { RefreshTokenService } from '../src/auth/services/refresh-token.service';
import { PrismaService } from '../src/prisma/prisma.service';
import { Response } from 'express';
import * as request from 'supertest';

type MockResponse = Response & {
  cookie: jest.Mock;
  redirect: jest.Mock;
};

const createMockRes = (): MockResponse =>
  ({
    cookie: jest.fn(),
    redirect: jest.fn(),
  }) as unknown as MockResponse;

describe('AuthModule', () => {
  describe('/auth/google (GET)', () => {
    describe('When the user tries to login with Google', () => {
      it('Should redirect to Google OAuth', async () => {
        await getRequest().get('/auth/google').expect(302);
      });
    });
  });

  describe('/auth/github (GET)', () => {
    describe('When the user tries to login with Github', () => {
      it('Should redirect to Github OAuth', async () => {
        await getRequest().get('/auth/github').expect(302);
      });
    });
  });

  describe('/auth/profile (GET)', () => {
    describe('When the user tries to access their profile without being authenticated', () => {
      it('Should throw an 401 error when no session is provided', async () => {
        await getRequest().get('/auth/profile').expect(401);
      });

      it('Should throw an 401 error when invalid session is provided in cookie', async () => {
        await getRequest()
          .get('/auth/profile')
          .set('Cookie', ['AUTH_TOKEN=invalid-session-id'])
          .expect(401);
      });
    });

    describe('When the user has a valid authenticated session in cookie', () => {
      it('Should allow access and return user profile from AUTH_TOKEN cookie, and create refresh token in DB', async () => {
        const authService = getApp().get(AuthService);
        const prisma = getApp().get(PrismaService);

        const mockRes = createMockRes();

        await authService.redirectToAuthUrl(
          {
            provider: 'GOOGLE',
            providerId: 'google-e2e-123',
            email: 'e2e-user@example.com',
            firstName: 'E2E',
            lastName: 'User',
            picture: 'http://example.com/pic.jpg',
          },
          mockRes,
        );

        // Verify AUTH_TOKEN cookie was set
        expect(mockRes.cookie).toHaveBeenCalledWith(
          'AUTH_TOKEN',
          expect.any(String),
          expect.objectContaining({ httpOnly: true }),
        );

        // Verify REFRESH_TOKEN cookie was set
        expect(mockRes.cookie).toHaveBeenCalledWith(
          'REFRESH_TOKEN',
          expect.any(String),
          expect.objectContaining({ httpOnly: true }),
        );

        const sessionId = (
          mockRes.cookie.mock.calls.find(
            (call: unknown[]) => call[0] === 'AUTH_TOKEN',
          ) as [string, string]
        )[1];

        const rawRefreshToken = (
          mockRes.cookie.mock.calls.find(
            (call: unknown[]) => call[0] === 'REFRESH_TOKEN',
          ) as [string, string]
        )[1];

        const res = await getRequest()
          .get('/auth/profile')
          .set('Cookie', [`AUTH_TOKEN=${sessionId}`])
          .expect(200);

        expect(res.body).toMatchObject({
          email: 'e2e-user@example.com',
          firstName: 'E2E',
          lastName: 'User',
          picture: 'http://example.com/pic.jpg',
        });

        // Verify refresh token was created in DB for user and not stored as plaintext
        const dbUser = await prisma.user.findUnique({
          where: { email: 'e2e-user@example.com' },
          include: { refreshTokens: true },
        });

        expect(dbUser).toBeDefined();
        expect(dbUser?.refreshTokens.length).toBeGreaterThan(0);
        const tokenRecord = dbUser?.refreshTokens[0];
        expect(tokenRecord?.userId).toBe(dbUser?.id);
        expect(tokenRecord?.tokenHash).not.toBe(rawRefreshToken);
        expect(tokenRecord?.revoked).toBe(false);
      }, 15000);
    });
  });

  describe('/auth/logout (POST)', () => {
    describe('When logout is called without a valid session', () => {
      it('Should return 401 Unauthorized when no cookie is provided', async () => {
        await getRequest().post('/auth/logout').expect(401);
      });

      it('Should return 401 Unauthorized when an invalid cookie is provided', async () => {
        await getRequest()
          .post('/auth/logout')
          .set('Cookie', ['AUTH_TOKEN=non-existent-session-id'])
          .expect(401);
      });
    });

    describe('When logout is called with a valid session', () => {
      it('Should clear AUTH_TOKEN cookie, invalidate session, and reject subsequent profile requests', async () => {
        const authService = getApp().get(AuthService);

        const mockRes = createMockRes();

        await authService.redirectToAuthUrl(
          {
            provider: 'GITHUB',
            providerId: 'github-logout-123',
            email: 'logout-user@example.com',
            firstName: 'Logout',
            lastName: 'User',
          },
          mockRes,
        );

        const sessionId = (
          mockRes.cookie.mock.calls.find(
            (call: unknown[]) => call[0] === 'AUTH_TOKEN',
          ) as [string, string]
        )[1];

        // 1. Verify profile is accessible before logout
        await getRequest()
          .get('/auth/profile')
          .set('Cookie', [`AUTH_TOKEN=${sessionId}`])
          .expect(200);

        // 2. Perform logout
        const logoutRes = await getRequest()
          .post('/auth/logout')
          .set('Cookie', [`AUTH_TOKEN=${sessionId}`])
          .expect(200);

        expect(logoutRes.body).toEqual({ message: 'Logged out successfully' });

        // Verify Set-Cookie header contains cleared AUTH_TOKEN
        const setCookieHeader = logoutRes.headers['set-cookie'] as
          | string[]
          | string;
        const setCookieStr = Array.isArray(setCookieHeader)
          ? setCookieHeader.join(';')
          : setCookieHeader || '';
        expect(setCookieStr).toContain('AUTH_TOKEN=');

        // 3. Verify subsequent access to /auth/profile with the same session cookie is rejected (401)
        await getRequest()
          .get('/auth/profile')
          .set('Cookie', [`AUTH_TOKEN=${sessionId}`])
          .expect(401);
      }, 15000);
    });
  });

  describe('/auth/refresh (POST)', () => {
    const extractCookie = (
      res: request.Response,
      cookieName: string,
    ): string | undefined => {
      const setCookie = res.headers['set-cookie'] as
        | string[]
        | string
        | undefined;
      if (!setCookie) return undefined;
      const cookieArray = Array.isArray(setCookie) ? setCookie : [setCookie];
      for (const cookieStr of cookieArray) {
        const [nameVal] = cookieStr.split(';');
        const [name, ...val] = nameVal.split('=');
        if (name.trim() === cookieName) {
          return val.join('=');
        }
      }
      return undefined;
    };

    describe('When refresh is called without a refresh token cookie', () => {
      it('Should reject the request with 401 Unauthorized when missing REFRESH_TOKEN cookie', async () => {
        await getRequest().post('/auth/refresh').expect(401);
      });
    });

    describe('When refresh is called with an invalid refresh token', () => {
      it('Should reject the request with 401 Unauthorized when token does not exist', async () => {
        await getRequest()
          .post('/auth/refresh')
          .set('Cookie', ['REFRESH_TOKEN=non-existent-refresh-token-12345'])
          .expect(401);
      });
    });

    describe('When refresh is called with an expired refresh token', () => {
      it('Should reject the request with 401 Unauthorized when token is expired', async () => {
        const prisma = getApp().get(PrismaService);
        const refreshTokenService = getApp().get(RefreshTokenService);

        const testUser = await prisma.user.create({
          data: {
            email: 'expired-token-user@example.com',
            firstName: 'Expired',
            lastName: 'User',
          },
        });

        const rawToken = refreshTokenService.generateRawToken();
        const tokenHash = refreshTokenService.hashToken(rawToken);

        await prisma.refreshToken.create({
          data: {
            tokenHash,
            userId: testUser.id,
            expiresAt: new Date(Date.now() - 60000), // 1 minute in the past
            revoked: false,
          },
        });

        await getRequest()
          .post('/auth/refresh')
          .set('Cookie', [`REFRESH_TOKEN=${rawToken}`])
          .expect(401);
      });
    });

    describe('When refresh is called with a revoked refresh token', () => {
      it('Should reject the request with 401 Unauthorized when token is revoked', async () => {
        const prisma = getApp().get(PrismaService);
        const refreshTokenService = getApp().get(RefreshTokenService);

        const testUser = await prisma.user.create({
          data: {
            email: 'revoked-token-user@example.com',
            firstName: 'Revoked',
            lastName: 'User',
          },
        });

        const rawToken = refreshTokenService.generateRawToken();
        const tokenHash = refreshTokenService.hashToken(rawToken);

        await prisma.refreshToken.create({
          data: {
            tokenHash,
            userId: testUser.id,
            expiresAt: new Date(Date.now() + 1000000),
            revoked: true,
          },
        });

        await getRequest()
          .post('/auth/refresh')
          .set('Cookie', [`REFRESH_TOKEN=${rawToken}`])
          .expect(401);
      });
    });

    describe('When refresh is called with a valid refresh token', () => {
      it('Should successfully rotate token, return new cookies, invalidate old token, and allow profile access with new session', async () => {
        const authService = getApp().get(AuthService);
        const prisma = getApp().get(PrismaService);

        const mockRes = createMockRes();

        // 1. Initial login
        await authService.redirectToAuthUrl(
          {
            provider: 'GOOGLE',
            providerId: 'google-refresh-e2e-user',
            email: 'refresh-flow-user@example.com',
            firstName: 'Refresh',
            lastName: 'User',
          },
          mockRes,
        );

        const originalRefreshToken = (
          mockRes.cookie.mock.calls.find(
            (call: unknown[]) => call[0] === 'REFRESH_TOKEN',
          ) as [string, string]
        )[1];

        expect(originalRefreshToken).toBeDefined();

        // 2. Perform refresh
        const refreshRes = await getRequest()
          .post('/auth/refresh')
          .set('Cookie', [`REFRESH_TOKEN=${originalRefreshToken}`])
          .expect(200);

        // Security check: response body must never return raw tokens or hashes
        expect(refreshRes.body).toEqual({
          message: 'Token refreshed successfully',
        });
        expect(
          (refreshRes.body as Record<string, unknown>).accessToken,
        ).toBeUndefined();
        expect(
          (refreshRes.body as Record<string, unknown>).refreshToken,
        ).toBeUndefined();
        expect(
          (refreshRes.body as Record<string, unknown>).tokenHash,
        ).toBeUndefined();

        // Verify Set-Cookie headers contain new AUTH_TOKEN and REFRESH_TOKEN
        const newSessionId = extractCookie(refreshRes, 'AUTH_TOKEN');
        const newRefreshToken = extractCookie(refreshRes, 'REFRESH_TOKEN');

        expect(newSessionId).toBeDefined();
        expect(newRefreshToken).toBeDefined();
        expect(newRefreshToken).not.toBe(originalRefreshToken);

        // Verify HTTP-only and cookie attributes
        const rawSetCookie = refreshRes.headers['set-cookie'] as
          | string[]
          | string
          | undefined;
        const setCookieHeaders: string[] = Array.isArray(rawSetCookie)
          ? rawSetCookie
          : [rawSetCookie || ''];
        for (const cookieHeader of setCookieHeaders) {
          expect(cookieHeader.toLowerCase()).toContain('httponly');
        }

        // 3. Old refresh token must be invalid immediately after rotation
        await getRequest()
          .post('/auth/refresh')
          .set('Cookie', [`REFRESH_TOKEN=${originalRefreshToken}`])
          .expect(401);

        // Verify in DB that old token is marked revoked and raw token is not stored in DB
        const userWithTokens = await prisma.user.findUnique({
          where: { email: 'refresh-flow-user@example.com' },
          include: { refreshTokens: true },
        });

        expect(userWithTokens).toBeDefined();
        const oldDbToken = userWithTokens?.refreshTokens.find(
          (t) => t.tokenHash !== newRefreshToken && t.revoked === true,
        );
        expect(oldDbToken).toBeDefined();
        expect(oldDbToken?.revoked).toBe(true);

        // Verify raw token is never stored in DB
        for (const t of userWithTokens!.refreshTokens) {
          expect(t.tokenHash).not.toBe(originalRefreshToken);
          expect(t.tokenHash).not.toBe(newRefreshToken);
        }

        // 4. New AUTH_TOKEN session works and can access /auth/profile
        const profileRes = await getRequest()
          .get('/auth/profile')
          .set('Cookie', [`AUTH_TOKEN=${newSessionId}`])
          .expect(200);

        expect(profileRes.body).toMatchObject({
          email: 'refresh-flow-user@example.com',
          firstName: 'Refresh',
          lastName: 'User',
        });

        // 5. New refresh token works for subsequent rotation
        const secondRefreshRes = await getRequest()
          .post('/auth/refresh')
          .set('Cookie', [`REFRESH_TOKEN=${newRefreshToken}`])
          .expect(200);

        const thirdRefreshToken = extractCookie(
          secondRefreshRes,
          'REFRESH_TOKEN',
        );
        expect(thirdRefreshToken).toBeDefined();
        expect(thirdRefreshToken).not.toBe(newRefreshToken);
      }, 20000);
    });

    describe('When verifying refresh token user ownership', () => {
      it('Should correctly identify and rotate refresh token for distinct users', async () => {
        const authService = getApp().get(AuthService);

        const mockResA = createMockRes();
        const mockResB = createMockRes();

        await authService.redirectToAuthUrl(
          {
            provider: 'GOOGLE',
            providerId: 'google-user-alpha',
            email: 'alpha@example.com',
            firstName: 'Alpha',
          },
          mockResA,
        );

        await authService.redirectToAuthUrl(
          {
            provider: 'GITHUB',
            providerId: 'github-user-beta',
            email: 'beta@example.com',
            firstName: 'Beta',
          },
          mockResB,
        );

        const tokenA = (
          mockResA.cookie.mock.calls.find(
            (call: unknown[]) => call[0] === 'REFRESH_TOKEN',
          ) as [string, string]
        )[1];

        const tokenB = (
          mockResB.cookie.mock.calls.find(
            (call: unknown[]) => call[0] === 'REFRESH_TOKEN',
          ) as [string, string]
        )[1];

        // Refresh User A
        const refreshA = await getRequest()
          .post('/auth/refresh')
          .set('Cookie', [`REFRESH_TOKEN=${tokenA}`])
          .expect(200);

        const sessionA = extractCookie(refreshA, 'AUTH_TOKEN');
        const profileA = await getRequest()
          .get('/auth/profile')
          .set('Cookie', [`AUTH_TOKEN=${sessionA}`])
          .expect(200);
        expect((profileA.body as Record<string, unknown>).email).toBe(
          'alpha@example.com',
        );

        // Refresh User B
        const refreshB = await getRequest()
          .post('/auth/refresh')
          .set('Cookie', [`REFRESH_TOKEN=${tokenB}`])
          .expect(200);

        const sessionB = extractCookie(refreshB, 'AUTH_TOKEN');
        const profileB = await getRequest()
          .get('/auth/profile')
          .set('Cookie', [`AUTH_TOKEN=${sessionB}`])
          .expect(200);
        expect((profileB.body as Record<string, unknown>).email).toBe(
          'beta@example.com',
        );
      }, 20000);
    });

    describe('When concurrent refresh requests are made with the same refresh token', () => {
      it('Should allow exactly one rotation to succeed and reject the other with 401', async () => {
        const authService = getApp().get(AuthService);
        const prisma = getApp().get(PrismaService);

        const mockRes = createMockRes();

        await authService.redirectToAuthUrl(
          {
            provider: 'GOOGLE',
            providerId: 'google-concurrent-user',
            email: 'concurrent@example.com',
            firstName: 'Concurrent',
            lastName: 'User',
          },
          mockRes,
        );

        const rawRefreshToken = (
          mockRes.cookie.mock.calls.find(
            (call: unknown[]) => call[0] === 'REFRESH_TOKEN',
          ) as [string, string]
        )[1];

        // Execute two concurrent requests simultaneously with the same refresh token
        const [res1, res2] = await Promise.all([
          getRequest()
            .post('/auth/refresh')
            .set('Cookie', [`REFRESH_TOKEN=${rawRefreshToken}`]),
          getRequest()
            .post('/auth/refresh')
            .set('Cookie', [`REFRESH_TOKEN=${rawRefreshToken}`]),
        ]);

        const statuses = [res1.status, res2.status].sort();

        // Exactly one must succeed (200) and one must fail (401)
        expect(statuses).toEqual([200, 401]);

        // Check database: there should be exactly 1 revoked original token and 1 new active token
        const dbUser = await prisma.user.findUnique({
          where: { email: 'concurrent@example.com' },
          include: { refreshTokens: true },
        });

        expect(dbUser?.refreshTokens).toHaveLength(2);
        const activeTokens = dbUser?.refreshTokens.filter((t) => !t.revoked);
        const revokedTokens = dbUser?.refreshTokens.filter((t) => t.revoked);

        expect(activeTokens).toHaveLength(1);
        expect(revokedTokens).toHaveLength(1);
      }, 20000);
    });
  });

  describe('Rate Limiting on Sensitive Auth Endpoints', () => {
    it('Should include rate limit headers on sensitive endpoints', async () => {
      const res = await getRequest().post('/auth/refresh').expect(401);
      expect(res.headers['x-ratelimit-limit']).toBeDefined();
    });

    it('Should include rate limit headers on OAuth initiation endpoints', async () => {
      const res = await getRequest().get('/auth/google');
      expect(res.headers['x-ratelimit-limit']).toBeDefined();
    });
  });
});
