import { Test, TestingModule } from '@nestjs/testing';
import {
  RefreshTokenService,
  CreatedRefreshToken,
  SanitizedRefreshToken,
  RotatedRefreshTokenResult,
  RefreshTokenRecord,
  UserRecord,
} from './refresh-token.service';
import { PrismaService } from 'src/prisma/prisma.service';

describe('RefreshTokenService', () => {
  let service: RefreshTokenService;
  let prisma: {
    $transaction: jest.Mock;
    refreshToken: {
      create: jest.Mock<Promise<RefreshTokenRecord>, [unknown]>;
      findFirst: jest.Mock<
        Promise<(RefreshTokenRecord & { user?: UserRecord | null }) | null>,
        [unknown]
      >;
      update: jest.Mock<Promise<RefreshTokenRecord>, [unknown]>;
      updateMany: jest.Mock<Promise<{ count: number }>, [unknown]>;
      deleteMany: jest.Mock<Promise<{ count: number }>, [unknown]>;
    };
  };

  const mockUserId = 'user-test-cuid-123';
  const mockTokenId = 'refresh-token-cuid-456';

  beforeEach(async () => {
    const mockPrisma = {
      $transaction: jest.fn(),
      refreshToken: {
        create: jest.fn<Promise<RefreshTokenRecord>, [unknown]>(),
        findFirst: jest.fn<
          Promise<(RefreshTokenRecord & { user?: UserRecord | null }) | null>,
          [unknown]
        >(),
        update: jest.fn<Promise<RefreshTokenRecord>, [unknown]>(),
        updateMany: jest.fn<Promise<{ count: number }>, [unknown]>(),
        deleteMany: jest.fn<Promise<{ count: number }>, [unknown]>(),
      },
    };
    mockPrisma.$transaction.mockImplementation(
      <T>(cb: (tx: unknown) => Promise<T>): Promise<T> => cb(mockPrisma),
    );

    const module: TestingModule = await Test.createTestingModule({
      providers: [
        RefreshTokenService,
        { provide: PrismaService, useValue: mockPrisma },
      ],
    }).compile();

    service = module.get(RefreshTokenService);
    prisma = mockPrisma;
  });

  it('should be defined', () => {
    expect(service).toBeDefined();
  });

  describe('generateRawToken', () => {
    it('should generate a cryptographically secure random 64-character hex string', () => {
      const token1 = service.generateRawToken();
      const token2 = service.generateRawToken();

      expect(typeof token1).toBe('string');
      expect(token1).toHaveLength(64);
      expect(token2).toHaveLength(64);
      expect(token1).not.toBe(token2);
    });
  });

  describe('hashToken', () => {
    it('should securely hash the token using SHA-256', () => {
      const raw = 'test-raw-token-123';
      const hash1 = service.hashToken(raw);
      const hash2 = service.hashToken(raw);

      expect(hash1).toBe(hash2);
      expect(hash1).toHaveLength(64);
      expect(hash1).not.toContain(raw);
    });
  });

  describe('createRefreshToken', () => {
    it('should create a refresh token record with hash and expiration, and return raw token without exposing hash', async () => {
      const now = new Date();
      const ttlMs = 1000 * 60 * 60 * 24 * 7; // 7 days

      prisma.refreshToken.create.mockImplementation(
        (args: unknown): Promise<RefreshTokenRecord> => {
          const { data } = args as {
            data: {
              tokenHash: string;
              userId: string;
              expiresAt: Date;
              revoked: boolean;
            };
          };
          return Promise.resolve({
            id: mockTokenId,
            tokenHash: data.tokenHash,
            userId: data.userId,
            expiresAt: data.expiresAt,
            createdAt: now,
            revoked: data.revoked,
          });
        },
      );

      const result: CreatedRefreshToken = await service.createRefreshToken(
        mockUserId,
        ttlMs,
      );

      expect(prisma.refreshToken.create).toHaveBeenCalledWith({
        data: {
          tokenHash: expect.any(String) as unknown,
          userId: mockUserId,
          expiresAt: expect.any(Date) as unknown,
          revoked: false,
        },
      });

      const rawCalls = prisma.refreshToken.create.mock.calls;
      const firstArg = rawCalls[0]?.[0] as
        | {
            data: {
              tokenHash: string;
              userId: string;
              expiresAt: Date;
              revoked: boolean;
            };
          }
        | undefined;
      expect(firstArg?.data.tokenHash).not.toBe(result.token);
      expect(service.hashToken(result.token)).toBe(firstArg?.data.tokenHash);

      // Verify returned object does NOT expose tokenHash
      expect(result).toHaveProperty('token');
      expect(result).toHaveProperty('id', mockTokenId);
      expect(result).toHaveProperty('userId', mockUserId);
      expect(result).toHaveProperty('expiresAt');
      expect(result).toHaveProperty('createdAt', now);
      expect(result).toHaveProperty('revoked', false);
      expect(
        (result as unknown as Record<string, unknown>).tokenHash,
      ).toBeUndefined();
    });
  });

  describe('validateRefreshToken', () => {
    const rawToken = 'valid-raw-refresh-token';

    it('should return sanitized token record if token is valid, active, and unexpired', async () => {
      const tokenHash = service.hashToken(rawToken);
      const futureDate = new Date(Date.now() + 100000);
      const createdAt = new Date();

      prisma.refreshToken.findFirst.mockResolvedValueOnce({
        id: mockTokenId,
        tokenHash,
        userId: mockUserId,
        expiresAt: futureDate,
        createdAt,
        revoked: false,
        user: { id: mockUserId, email: 'test@example.com' },
      });

      const result: SanitizedRefreshToken | null =
        await service.validateRefreshToken(rawToken);

      expect(prisma.refreshToken.findFirst).toHaveBeenCalledWith({
        where: {
          tokenHash,
        },
        include: {
          user: true,
        },
      });

      expect(result).toEqual({
        id: mockTokenId,
        userId: mockUserId,
        expiresAt: futureDate,
        createdAt,
        revoked: false,
        user: { id: mockUserId, email: 'test@example.com' },
      });
      expect(
        (result as unknown as Record<string, unknown>).tokenHash,
      ).toBeUndefined();
    });

    it('should return null if token does not exist in database', async () => {
      prisma.refreshToken.findFirst.mockResolvedValueOnce(null);

      const result = await service.validateRefreshToken('unknown-token');

      expect(result).toBeNull();
    });

    it('should return null if token is revoked', async () => {
      const tokenHash = service.hashToken(rawToken);

      prisma.refreshToken.findFirst.mockResolvedValueOnce({
        id: mockTokenId,
        tokenHash,
        userId: mockUserId,
        expiresAt: new Date(Date.now() + 100000),
        createdAt: new Date(),
        revoked: true,
      });

      const result = await service.validateRefreshToken(rawToken);

      expect(result).toBeNull();
    });

    it('should return null if token has expired', async () => {
      const tokenHash = service.hashToken(rawToken);

      prisma.refreshToken.findFirst.mockResolvedValueOnce({
        id: mockTokenId,
        tokenHash,
        userId: mockUserId,
        expiresAt: new Date(Date.now() - 5000), // in the past
        createdAt: new Date(),
        revoked: false,
      });

      const result = await service.validateRefreshToken(rawToken);

      expect(result).toBeNull();
    });
  });

  describe('rotateRefreshToken', () => {
    const rawToken = 'valid-raw-refresh-token';
    const mockUser = { id: mockUserId, email: 'test@example.com' };

    it('should atomically revoke existing token, create new token, and return user with new token', async () => {
      const tokenHash = service.hashToken(rawToken);
      const now = new Date();
      const futureDate = new Date(Date.now() + 1000000);

      prisma.refreshToken.updateMany.mockResolvedValueOnce({
        count: 1,
      });

      prisma.refreshToken.findFirst.mockResolvedValueOnce({
        id: mockTokenId,
        tokenHash,
        userId: mockUserId,
        expiresAt: futureDate,
        createdAt: now,
        revoked: true,
        user: mockUser,
      });

      prisma.refreshToken.create.mockImplementationOnce(
        (args: unknown): Promise<RefreshTokenRecord> => {
          const { data } = args as {
            data: {
              tokenHash: string;
              userId: string;
              expiresAt: Date;
              revoked: boolean;
            };
          };
          return Promise.resolve({
            id: 'new-token-id-789',
            tokenHash: data.tokenHash,
            userId: data.userId,
            expiresAt: data.expiresAt,
            createdAt: now,
            revoked: false,
          });
        },
      );

      const result: RotatedRefreshTokenResult | null =
        await service.rotateRefreshToken(rawToken);

      expect(prisma.refreshToken.updateMany).toHaveBeenCalledWith({
        where: {
          tokenHash,
          revoked: false,
          expiresAt: { gt: expect.any(Date) as unknown },
        },
        data: {
          revoked: true,
        },
      });

      expect(prisma.refreshToken.findFirst).toHaveBeenCalledWith({
        where: {
          tokenHash,
        },
        include: {
          user: true,
        },
      });

      expect(prisma.refreshToken.create).toHaveBeenCalledWith({
        data: {
          tokenHash: expect.any(String) as unknown,
          userId: mockUserId,
          expiresAt: expect.any(Date) as unknown,
          revoked: false,
        },
      });

      expect(result).not.toBeNull();
      expect(result?.user).toEqual(mockUser);
      expect(result?.newRefreshToken.id).toBe('new-token-id-789');
      expect(result?.newRefreshToken.userId).toBe(mockUserId);
      expect(result?.newRefreshToken.token).toBeDefined();
      expect(result?.newRefreshToken.token).not.toBe(rawToken);
      expect(
        (result?.newRefreshToken as unknown as Record<string, unknown>)
          .tokenHash,
      ).toBeUndefined();
    });

    it('should return null when raw token is empty or invalid string', async () => {
      expect(await service.rotateRefreshToken('')).toBeNull();
      expect(await service.rotateRefreshToken('   ')).toBeNull();
      expect(
        await service.rotateRefreshToken(null as unknown as string),
      ).toBeNull();
    });

    it('should return null if token update count is 0 (already revoked / expired / non-existent)', async () => {
      prisma.refreshToken.updateMany.mockResolvedValueOnce({
        count: 0,
      });

      const result = await service.rotateRefreshToken(rawToken);

      expect(result).toBeNull();
      expect(prisma.refreshToken.create).not.toHaveBeenCalled();
    });

    it('should return null if record user is not found after revocation', async () => {
      prisma.refreshToken.updateMany.mockResolvedValueOnce({
        count: 1,
      });

      prisma.refreshToken.findFirst.mockResolvedValueOnce(null);

      const result = await service.rotateRefreshToken(rawToken);

      expect(result).toBeNull();
      expect(prisma.refreshToken.create).not.toHaveBeenCalled();
    });
  });

  describe('revokeRefreshToken', () => {
    it('should mark token as revoked by id', async () => {
      const now = new Date();
      prisma.refreshToken.update.mockResolvedValueOnce({
        id: mockTokenId,
        tokenHash: 'some-hash',
        userId: mockUserId,
        expiresAt: now,
        createdAt: now,
        revoked: true,
      });

      const result: SanitizedRefreshToken =
        await service.revokeRefreshToken(mockTokenId);

      expect(prisma.refreshToken.update).toHaveBeenCalledWith({
        where: { id: mockTokenId },
        data: { revoked: true },
      });
      expect(result).toEqual({
        id: mockTokenId,
        userId: mockUserId,
        expiresAt: now,
        createdAt: now,
        revoked: true,
      });
      expect(
        (result as unknown as Record<string, unknown>).tokenHash,
      ).toBeUndefined();
    });
  });

  describe('revokeRefreshTokenByToken', () => {
    it('should mark token as revoked by raw token', async () => {
      const rawToken = 'token-to-revoke';
      const tokenHash = service.hashToken(rawToken);

      prisma.refreshToken.updateMany.mockResolvedValueOnce({
        count: 1,
      });

      const count = await service.revokeRefreshTokenByToken(rawToken);

      expect(prisma.refreshToken.updateMany).toHaveBeenCalledWith({
        where: { tokenHash, revoked: false },
        data: { revoked: true },
      });
      expect(count).toBe(1);
    });
  });

  describe('revokeAllUserRefreshTokens', () => {
    it('should mark all active tokens for a user as revoked', async () => {
      prisma.refreshToken.updateMany.mockResolvedValueOnce({
        count: 3,
      });

      const count = await service.revokeAllUserRefreshTokens(mockUserId);

      expect(prisma.refreshToken.updateMany).toHaveBeenCalledWith({
        where: { userId: mockUserId, revoked: false },
        data: { revoked: true },
      });
      expect(count).toBe(3);
    });
  });

  describe('deleteExpiredTokens', () => {
    it('should delete tokens that have expired', async () => {
      prisma.refreshToken.deleteMany.mockResolvedValueOnce({
        count: 5,
      });

      const count = await service.deleteExpiredTokens();

      expect(prisma.refreshToken.deleteMany).toHaveBeenCalledWith({
        where: {
          expiresAt: {
            lt: expect.any(Date) as unknown,
          },
        },
      });
      expect(count).toBe(5);
    });
  });
});
