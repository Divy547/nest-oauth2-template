import { Test, TestingModule } from '@nestjs/testing';
import { AuthService } from './auth.service';
import { ConfigService } from '../../config/services/config.service';
import { JwtService } from '@nestjs/jwt';
import { UsersService } from 'src/user/user.service';
import { PinoLogger } from 'nestjs-pino';
import { HttpException } from '@nestjs/common';
import { Request, Response } from 'express';
import { Cache } from 'cache-manager';
import { OAuthProfile } from '../interfaces/oauth-profile.interface';
import { User } from 'generated/prisma/client';
import { RefreshTokenService } from './refresh-token.service';

describe('auth/services/auth-service', () => {
  let service: AuthService;
  let usersService: {
    findOrCreateOAuthUser: jest.Mock;
  };
  let logger: jest.Mocked<PinoLogger>;
  let cacheManager: {
    get: jest.Mock;
    set: jest.Mock;
    del: jest.Mock;
  };
  let jwtService: {
    signAsync: jest.Mock;
    verifyAsync: jest.Mock;
  };
  let refreshTokenService: {
    createRefreshToken: jest.Mock;
    rotateRefreshToken: jest.Mock;
  };

  const mockProfile: OAuthProfile = {
    provider: 'GOOGLE',
    providerId: 'google-123',
    email: 'test@example.com',
    firstName: 'Test',
    lastName: 'User',
    picture: 'http://example.com/pic.jpg',
  };

  const mockUser: User = {
    id: 'user-cuid-123',
    email: 'test@example.com',
    firstName: 'Test',
    lastName: 'User',
    picture: 'http://example.com/pic.jpg',
    createdAt: new Date(),
    updatedAt: new Date(),
  };

  beforeEach(async () => {
    const mockConfigService = {
      nodeEnv: 'test',
      authRedirectUrl: 'http://localhost:3000/redirect',
      jwtSecret: 'test-secret',
    };

    logger = {
      error: jest.fn(),
      info: jest.fn(),
      debug: jest.fn(),
      warn: jest.fn(),
    } as unknown as jest.Mocked<PinoLogger>;

    const mockJwtService = {
      signAsync: jest.fn().mockResolvedValue('mocked.jwt.token'),
      verifyAsync: jest.fn(),
    };

    const mockUsersService = {
      findOrCreateOAuthUser: jest.fn().mockResolvedValue(mockUser),
    };

    const mockRefreshTokenService = {
      createRefreshToken: jest.fn().mockResolvedValue({
        token: 'mocked.raw.refresh.token',
        id: 'refresh-token-id-123',
        userId: mockUser.id,
        expiresAt: new Date(Date.now() + 1000000),
        createdAt: new Date(),
        revoked: false,
      }),
      rotateRefreshToken: jest.fn().mockResolvedValue({
        user: mockUser,
        newRefreshToken: {
          token: 'new.mocked.raw.refresh.token',
          id: 'new-refresh-token-id-456',
          userId: mockUser.id,
          expiresAt: new Date(Date.now() + 1000000),
          createdAt: new Date(),
          revoked: false,
        },
      }),
    };

    const mockCacheManager = {
      get: jest.fn(),
      set: jest.fn(),
      del: jest.fn(),
    };

    const module: TestingModule = await Test.createTestingModule({
      providers: [
        AuthService,
        { provide: ConfigService, useValue: mockConfigService },
        { provide: 'PinoLogger:AuthService', useValue: logger },
        { provide: JwtService, useValue: mockJwtService },
        { provide: UsersService, useValue: mockUsersService },
        { provide: RefreshTokenService, useValue: mockRefreshTokenService },
        { provide: 'CACHE_MANAGER', useValue: mockCacheManager },
      ],
    }).compile();

    service = module.get<AuthService>(AuthService);
    usersService = module.get(UsersService);
    cacheManager = module.get('CACHE_MANAGER');
    jwtService = module.get(JwtService);
    refreshTokenService = module.get(RefreshTokenService);
  });

  it('should be defined', () => {
    expect(service).toBeDefined();
  });

  describe('login', () => {
    it('should log in a user, create refresh token, and return access token and refresh token', async () => {
      const result = await service.login(mockProfile);

      expect(usersService.findOrCreateOAuthUser).toHaveBeenCalledWith(
        mockProfile,
      );
      expect(refreshTokenService.createRefreshToken).toHaveBeenCalledWith(
        mockUser.id,
      );
      expect(result).toEqual({
        accessToken: 'mocked.jwt.token',
        refreshToken: 'mocked.raw.refresh.token',
      });
    });

    it('should throw an error when email is missing', async () => {
      const profileWithoutEmail = { ...mockProfile, email: '' };

      await expect(service.login(profileWithoutEmail)).rejects.toThrow(
        HttpException,
      );
    });

    it('should throw an error when user service fails', async () => {
      usersService.findOrCreateOAuthUser.mockRejectedValueOnce(
        new Error('DB error'),
      );

      await expect(service.login(mockProfile)).rejects.toThrow(HttpException);
    });

    it('should throw an error when refresh token creation fails', async () => {
      refreshTokenService.createRefreshToken.mockRejectedValueOnce(
        new Error('Prisma error'),
      );

      await expect(service.login(mockProfile)).rejects.toThrow(HttpException);
    });
  });

  describe('redirectToAuthUrl', () => {
    it('should set HTTP-only AUTH_TOKEN and REFRESH_TOKEN cookies and redirect', async () => {
      const res = {
        cookie: jest.fn(),
        redirect: jest.fn(),
      };

      await service.redirectToAuthUrl(mockProfile, res as unknown as Response);

      expect(cacheManager.set).toHaveBeenCalledWith(
        expect.any(String),
        'mocked.jwt.token',
        expect.any(Number),
      );
      expect(res.cookie).toHaveBeenCalledWith(
        'AUTH_TOKEN',
        expect.any(String),
        expect.objectContaining({
          httpOnly: true,
        }),
      );
      expect(res.cookie).toHaveBeenCalledWith(
        'REFRESH_TOKEN',
        'mocked.raw.refresh.token',
        expect.objectContaining({
          httpOnly: true,
        }),
      );
      expect(res.redirect).toHaveBeenCalledWith(
        'http://localhost:3000/redirect',
      );
    });
  });

  describe('getUserInfo', () => {
    const sessionId = 'session-id-123';
    const jwtPayload = {
      id: 'user-cuid-123',
      email: 'test@example.com',
      firstName: 'Test',
      lastName: 'User',
      picture: 'http://example.com/pic.jpg',
    };

    it('should return user info from session token', async () => {
      cacheManager.get.mockResolvedValueOnce('mocked.jwt.token');
      jwtService.verifyAsync.mockResolvedValueOnce(jwtPayload);

      const result = await service.getUserInfo(sessionId);

      expect(cacheManager.get).toHaveBeenCalledWith(sessionId);
      expect(result).toEqual(jwtPayload);
    });

    it('should throw if session ID is not found in cache', async () => {
      cacheManager.get.mockResolvedValueOnce(null);

      await expect(service.getUserInfo(sessionId)).rejects.toThrow(
        HttpException,
      );
    });

    it('should throw if token is invalid during verify process', async () => {
      cacheManager.get.mockResolvedValueOnce('invalid.token');
      jwtService.verifyAsync.mockRejectedValueOnce(new Error('Invalid token'));

      await expect(service.getUserInfo(sessionId)).rejects.toThrow(
        HttpException,
      );
    });

    it('should throw and clear cache if token is expired', async () => {
      cacheManager.get.mockResolvedValueOnce('expired.token');
      const error = new Error('TokenExpired');
      error.name = 'TokenExpiredError';
      jwtService.verifyAsync.mockRejectedValueOnce(error);

      await expect(service.getUserInfo(sessionId)).rejects.toThrow(
        HttpException,
      );
      expect(cacheManager.del).toHaveBeenCalledWith(sessionId);
    });
  });

  describe('extractRefreshToken', () => {
    it('should extract refresh token from req.cookies', () => {
      const req = {
        cookies: { REFRESH_TOKEN: 'cookie-refresh-token' },
      } as unknown as Request;

      expect(service.extractRefreshToken(req)).toBe('cookie-refresh-token');
    });

    it('should extract refresh token from req.headers.cookie string', () => {
      const req = {
        headers: {
          cookie:
            'AUTH_TOKEN=sess-123; REFRESH_TOKEN=header-cookie-refresh; foo=bar',
        },
      } as unknown as Request;

      expect(service.extractRefreshToken(req)).toBe('header-cookie-refresh');
    });

    it('should fallback to refresh_token header when cookie is missing', () => {
      const req = {
        headers: {
          refresh_token: 'header-refresh-token',
        },
      } as unknown as Request;

      expect(service.extractRefreshToken(req)).toBe('header-refresh-token');
    });

    it('should return undefined when no refresh token is provided', () => {
      const req = {
        headers: {},
      } as unknown as Request;

      expect(service.extractRefreshToken(req)).toBeUndefined();
    });
  });

  describe('refresh', () => {
    const rawRefreshToken = 'valid.raw.refresh.token';

    it('should rotate refresh token, generate new JWT and session, set cookies, and return success message without tokens', async () => {
      const req = {
        cookies: { REFRESH_TOKEN: rawRefreshToken },
      } as unknown as Request;

      const res = {
        cookie: jest.fn(),
      };

      const result = await service.refresh(req, res as unknown as Response);

      expect(refreshTokenService.rotateRefreshToken).toHaveBeenCalledWith(
        rawRefreshToken,
      );
      expect(jwtService.signAsync).toHaveBeenCalledWith({
        id: mockUser.id,
        email: mockUser.email,
        firstName: mockUser.firstName,
        lastName: mockUser.lastName,
        picture: mockUser.picture,
      });
      expect(cacheManager.set).toHaveBeenCalledWith(
        expect.any(String),
        'mocked.jwt.token',
        expect.any(Number),
      );
      expect(res.cookie).toHaveBeenCalledWith(
        'AUTH_TOKEN',
        expect.any(String),
        expect.objectContaining({ httpOnly: true }),
      );
      expect(res.cookie).toHaveBeenCalledWith(
        'REFRESH_TOKEN',
        'new.mocked.raw.refresh.token',
        expect.objectContaining({ httpOnly: true }),
      );
      expect(result).toEqual({ message: 'Token refreshed successfully' });
      expect((result as Record<string, unknown>).accessToken).toBeUndefined();
      expect((result as Record<string, unknown>).refreshToken).toBeUndefined();
    });

    it('should throw 401 Unauthorized when REFRESH_TOKEN cookie is missing', async () => {
      const req = {
        headers: {},
      } as unknown as Request;
      const res = { cookie: jest.fn() };

      await expect(
        service.refresh(req, res as unknown as Response),
      ).rejects.toThrow(HttpException);
      expect(refreshTokenService.rotateRefreshToken).not.toHaveBeenCalled();
    });

    it('should throw 401 Unauthorized when rotateRefreshToken returns null (invalid / expired / revoked)', async () => {
      const req = {
        cookies: { REFRESH_TOKEN: 'invalid-or-expired-token' },
      } as unknown as Request;
      const res = { cookie: jest.fn() };

      refreshTokenService.rotateRefreshToken.mockResolvedValueOnce(null);

      await expect(
        service.refresh(req, res as unknown as Response),
      ).rejects.toThrow(HttpException);
    });

    it('should throw 500 when rotateRefreshToken throws unexpected error', async () => {
      const req = {
        cookies: { REFRESH_TOKEN: rawRefreshToken },
      } as unknown as Request;
      const res = { cookie: jest.fn() };

      refreshTokenService.rotateRefreshToken.mockRejectedValueOnce(
        new Error('Database connection failed'),
      );

      await expect(
        service.refresh(req, res as unknown as Response),
      ).rejects.toThrow(HttpException);
    });
  });

  describe('logout', () => {
    it('should remove session from cache and clear AUTH_TOKEN and REFRESH_TOKEN cookies', async () => {
      const sessionId = 'session-to-logout-123';
      const res = {
        clearCookie: jest.fn(),
      };

      const result = await service.logout(
        sessionId,
        res as unknown as Response,
      );

      expect(cacheManager.del).toHaveBeenCalledWith(sessionId);
      expect(res.clearCookie).toHaveBeenCalledWith(
        'AUTH_TOKEN',
        expect.objectContaining({
          httpOnly: true,
          sameSite: 'lax',
          path: '/',
        }),
      );
      expect(res.clearCookie).toHaveBeenCalledWith(
        'REFRESH_TOKEN',
        expect.objectContaining({
          httpOnly: true,
          sameSite: 'lax',
          path: '/',
        }),
      );
      expect(result).toEqual({ message: 'Logged out successfully' });
    });
  });
});
