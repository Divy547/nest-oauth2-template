import { Injectable } from '@nestjs/common';
import { PrismaService } from 'src/prisma/prisma.service';
import { createHash, randomBytes } from 'crypto';

export const DEFAULT_REFRESH_TOKEN_TTL_MS = 7 * 24 * 60 * 60 * 1000; // 7 days

export interface UserRecord {
  id: string;
  email: string;
  firstName?: string | null;
  lastName?: string | null;
  picture?: string | null;
  createdAt?: Date;
  updatedAt?: Date;
}

export interface CreatedRefreshToken {
  token: string;
  id: string;
  userId: string;
  expiresAt: Date;
  createdAt: Date;
  revoked: boolean;
}

export interface SanitizedRefreshToken {
  id: string;
  userId: string;
  expiresAt: Date;
  createdAt: Date;
  revoked: boolean;
  user?: UserRecord;
}

export interface RotatedRefreshTokenResult {
  user: UserRecord;
  newRefreshToken: CreatedRefreshToken;
}

export interface RefreshTokenRecord {
  id: string;
  tokenHash: string;
  expiresAt: Date;
  createdAt: Date;
  revoked: boolean;
  userId: string;
}

@Injectable()
export class RefreshTokenService {
  constructor(private readonly prisma: PrismaService) {}

  generateRawToken(): string {
    return randomBytes(32).toString('hex');
  }

  hashToken(token: string): string {
    return createHash('sha256').update(token).digest('hex');
  }

  async createRefreshToken(
    userId: string,
    expiresInMs: number = DEFAULT_REFRESH_TOKEN_TTL_MS,
  ): Promise<CreatedRefreshToken> {
    const rawToken = this.generateRawToken();
    const tokenHash = this.hashToken(rawToken);
    const expiresAt = new Date(Date.now() + expiresInMs);

    const saved = await this.prisma.refreshToken.create({
      data: {
        tokenHash,
        userId,
        expiresAt,
        revoked: false,
      },
    });
    const record = saved as unknown as RefreshTokenRecord;

    return {
      token: rawToken,
      id: record.id,
      userId: record.userId,
      expiresAt: record.expiresAt,
      createdAt: record.createdAt,
      revoked: record.revoked,
    };
  }

  async validateRefreshToken(
    rawToken: string,
    userId?: string,
  ): Promise<SanitizedRefreshToken | null> {
    const tokenHash = this.hashToken(rawToken);

    const rawRecord = await this.prisma.refreshToken.findFirst({
      where: {
        tokenHash,
        ...(userId ? { userId } : {}),
      },
      include: {
        user: true,
      },
    });

    if (!rawRecord) {
      return null;
    }

    const record = rawRecord as unknown as RefreshTokenRecord & {
      user?: UserRecord;
    };

    if (record.revoked) {
      return null;
    }

    if (record.expiresAt.getTime() <= Date.now()) {
      return null;
    }

    return {
      id: record.id,
      userId: record.userId,
      expiresAt: record.expiresAt,
      createdAt: record.createdAt,
      revoked: record.revoked,
      ...(record.user ? { user: record.user } : {}),
    };
  }

  async rotateRefreshToken(
    rawToken: string,
    expiresInMs: number = DEFAULT_REFRESH_TOKEN_TTL_MS,
  ): Promise<RotatedRefreshTokenResult | null> {
    if (!rawToken || typeof rawToken !== 'string' || !rawToken.trim()) {
      return null;
    }

    const tokenHash = this.hashToken(rawToken);

    return await this.prisma.$transaction(async (tx) => {
      const now = new Date();

      const updateResult = await tx.refreshToken.updateMany({
        where: {
          tokenHash,
          revoked: false,
          expiresAt: { gt: now },
        },
        data: {
          revoked: true,
        },
      });

      if (updateResult.count === 0) {
        return null;
      }

      const rawRecord = await tx.refreshToken.findFirst({
        where: {
          tokenHash,
        },
        include: {
          user: true,
        },
      });

      if (!rawRecord) {
        return null;
      }

      const record = rawRecord as unknown as RefreshTokenRecord & {
        user: UserRecord;
      };
      if (!record.user) {
        return null;
      }

      const newRawToken = this.generateRawToken();
      const newTokenHash = this.hashToken(newRawToken);
      const expiresAt = new Date(Date.now() + expiresInMs);

      const saved = await tx.refreshToken.create({
        data: {
          tokenHash: newTokenHash,
          userId: record.userId,
          expiresAt,
          revoked: false,
        },
      });
      const savedRecord = saved as unknown as RefreshTokenRecord;

      return {
        user: record.user,
        newRefreshToken: {
          token: newRawToken,
          id: savedRecord.id,
          userId: savedRecord.userId,
          expiresAt: savedRecord.expiresAt,
          createdAt: savedRecord.createdAt,
          revoked: savedRecord.revoked,
        },
      };
    });
  }

  async revokeRefreshToken(id: string): Promise<SanitizedRefreshToken> {
    const updated = await this.prisma.refreshToken.update({
      where: { id },
      data: { revoked: true },
    });
    const record = updated as unknown as RefreshTokenRecord;

    return {
      id: record.id,
      userId: record.userId,
      expiresAt: record.expiresAt,
      createdAt: record.createdAt,
      revoked: record.revoked,
    };
  }

  async revokeRefreshTokenByToken(rawToken: string): Promise<number> {
    const tokenHash = this.hashToken(rawToken);

    const result = await this.prisma.refreshToken.updateMany({
      where: { tokenHash, revoked: false },
      data: { revoked: true },
    });

    return result.count;
  }

  async revokeAllUserRefreshTokens(userId: string): Promise<number> {
    const result = await this.prisma.refreshToken.updateMany({
      where: { userId, revoked: false },
      data: { revoked: true },
    });

    return result.count;
  }

  async deleteExpiredTokens(): Promise<number> {
    const result = await this.prisma.refreshToken.deleteMany({
      where: {
        expiresAt: {
          lt: new Date(),
        },
      },
    });

    return result.count;
  }
}
