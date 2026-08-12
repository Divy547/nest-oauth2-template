import { Inject, Injectable } from '@nestjs/common';

import { User } from 'generated/prisma/client';

import { JwtService } from '@nestjs/jwt';

import { Request, Response } from 'express';
import { ConfigService } from '../../config/services/config.service';
import { InjectPinoLogger, PinoLogger } from 'nestjs-pino';
import { Cache, CACHE_MANAGER } from '@nestjs/cache-manager';
import { v4 as uuidv4 } from 'uuid';
import {
  AUTH_COOKIE_NAME,
  REFRESH_COOKIE_NAME,
  REFRESH_HEADER_NAME,
} from '../constants/cookie';
import { AuthException } from '../exceptions/auth.exception';
import { UsersService } from 'src/user/user.service';
import {
  RefreshTokenService,
  DEFAULT_REFRESH_TOKEN_TTL_MS,
  CreatedRefreshToken,
  RotatedRefreshTokenResult,
} from './refresh-token.service';
import { OAuthProfile } from '../interfaces/oauth-profile.interface';
import { JwtPayload } from '../interfaces/jwt-payload.interface';

@Injectable()
export class AuthService {
  constructor(
    @Inject(CACHE_MANAGER)
    private readonly cacheManager: Cache,

    @InjectPinoLogger(AuthService.name)
    private readonly logger: PinoLogger,

    private readonly usersService: UsersService,

    private readonly jwtService: JwtService,

    private readonly configService: ConfigService,

    private readonly refreshTokenService: RefreshTokenService,
  ) {}

  async login(profile: OAuthProfile | undefined): Promise<{
    accessToken: string;
    refreshToken: string;
  }> {
    if (!profile?.email) {
      throw AuthException.emailRequired();
    }

    let currentUser: User;

    try {
      currentUser = await this.usersService.findOrCreateOAuthUser(profile);
    } catch (error) {
      this.logger.error(error, 'Failed to authenticate OAuth user');
      throw AuthException.authenticationFailed();
    }

    const payload: JwtPayload = {
      id: currentUser.id,
      email: currentUser.email,
      firstName: currentUser.firstName,
      lastName: currentUser.lastName,
      picture: currentUser.picture,
    };

    const token = await this.jwtService.signAsync(payload);

    let refreshTokenRecord: CreatedRefreshToken;
    try {
      refreshTokenRecord = await this.refreshTokenService.createRefreshToken(
        currentUser.id,
      );
    } catch (error) {
      this.logger.error(error, 'Failed to create refresh token for OAuth user');
      throw AuthException.authenticationFailed();
    }

    return {
      accessToken: token,
      refreshToken: refreshTokenRecord.token,
    };
  }

  async redirectToAuthUrl(profile: OAuthProfile, res: Response) {
    const token = await this.login(profile);

    const sessionId = uuidv4();

    const cookieOptions = {
      httpOnly: true,
      secure: this.configService.nodeEnv !== 'development',
      sameSite: 'lax' as const,
      path: '/',
    };

    await this.cacheManager.set(
      sessionId,
      token.accessToken,
      DEFAULT_REFRESH_TOKEN_TTL_MS,
    );

    res.cookie(AUTH_COOKIE_NAME, sessionId, cookieOptions);

    if (token.refreshToken) {
      res.cookie(REFRESH_COOKIE_NAME, token.refreshToken, cookieOptions);
    }

    res.redirect(this.configService.authRedirectUrl);
  }

  async getUserInfo(sessionId: string): Promise<JwtPayload> {
    const userToken = await this.cacheManager.get<string>(sessionId);

    if (!userToken) {
      throw AuthException.invalidToken();
    }

    try {
      const userInfo = await this.jwtService.verifyAsync<JwtPayload>(
        userToken,
        {
          secret: this.configService.jwtSecret,
        },
      );

      return userInfo;
    } catch (error: unknown) {
      if (
        error &&
        typeof error === 'object' &&
        'name' in error &&
        error.name === 'TokenExpiredError'
      ) {
        await this.cacheManager.del(sessionId);
        throw AuthException.tokenExpired();
      }

      throw AuthException.invalidToken();
    }
  }

  extractRefreshToken(request: Request): string | undefined {
    const reqCookies = request.cookies as Record<string, string> | undefined;
    if (reqCookies?.[REFRESH_COOKIE_NAME]) {
      const cookieVal = reqCookies[REFRESH_COOKIE_NAME];
      if (typeof cookieVal === 'string' && cookieVal.trim()) {
        return cookieVal.trim();
      }
    }

    const cookieHeader = request.headers?.cookie;
    if (cookieHeader) {
      const cookies = cookieHeader.split(';').reduce(
        (acc, cookieStr) => {
          const [key, ...valueParts] = cookieStr.trim().split('=');
          if (key) {
            acc[key] = decodeURIComponent(valueParts.join('='));
          }
          return acc;
        },
        {} as Record<string, string>,
      );

      if (cookies[REFRESH_COOKIE_NAME] && cookies[REFRESH_COOKIE_NAME].trim()) {
        return cookies[REFRESH_COOKIE_NAME].trim();
      }
    }

    const headerValue = request.headers?.[REFRESH_HEADER_NAME];
    if (typeof headerValue === 'string' && headerValue.trim()) {
      return headerValue.trim();
    }

    return undefined;
  }

  async refresh(req: Request, res: Response) {
    const rawRefreshToken = this.extractRefreshToken(req);

    if (!rawRefreshToken) {
      throw AuthException.invalidToken();
    }

    let rotationResult: RotatedRefreshTokenResult | null;
    try {
      rotationResult =
        await this.refreshTokenService.rotateRefreshToken(rawRefreshToken);
    } catch (error) {
      this.logger.error(error, 'Failed to rotate refresh token');
      throw AuthException.authenticationFailed();
    }

    if (!rotationResult) {
      throw AuthException.invalidToken();
    }

    const { user: currentUser, newRefreshToken } = rotationResult;

    const payload: JwtPayload = {
      id: currentUser.id,
      email: currentUser.email,
      firstName: currentUser.firstName,
      lastName: currentUser.lastName,
      picture: currentUser.picture,
    };

    const token = await this.jwtService.signAsync(payload);

    const sessionId = uuidv4();

    await this.cacheManager.set(sessionId, token, DEFAULT_REFRESH_TOKEN_TTL_MS);

    const cookieOptions = {
      httpOnly: true,
      secure: this.configService.nodeEnv !== 'development',
      sameSite: 'lax' as const,
      path: '/',
    };

    res.cookie(AUTH_COOKIE_NAME, sessionId, cookieOptions);
    res.cookie(REFRESH_COOKIE_NAME, newRefreshToken.token, cookieOptions);

    return { message: 'Token refreshed successfully' };
  }

  async logout(sessionId: string, res: Response) {
    if (sessionId) {
      await this.cacheManager.del(sessionId);
    }

    const cookieOptions = {
      httpOnly: true,
      secure: this.configService.nodeEnv !== 'development',
      sameSite: 'lax' as const,
      path: '/',
    };

    res.clearCookie(AUTH_COOKIE_NAME, cookieOptions);
    res.clearCookie(REFRESH_COOKIE_NAME, cookieOptions);

    return { message: 'Logged out successfully' };
  }
}
