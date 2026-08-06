import { Inject, Injectable } from '@nestjs/common';

import { User } from 'generated/prisma/client';

import { JwtService } from '@nestjs/jwt';
import { UserInterface } from '../interfaces/user.interface';

import { Response } from 'express';
import { ConfigService } from '../../config/services/config.service';
import { InjectPinoLogger, PinoLogger } from 'nestjs-pino';
import { Cache, CACHE_MANAGER } from '@nestjs/cache-manager';
import { v4 as uuidv4 } from 'uuid';
import { AUTH_COOKIE_NAME } from '../constants/cookie';
import { AuthException } from '../exceptions/auth.exception';
import { UsersService } from 'src/user/user.service';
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
  ) { }

  async login(profile: OAuthProfile | undefined) {
    if (!profile?.email) {
      throw AuthException.emailRequired();
    }

    let currentUser;

    try {
      currentUser =
        await this.usersService.findOrCreateOAuthUser(profile);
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

    return {
      accessToken: token,
    };
  }

  async redirectToAuthUrl(profile: OAuthProfile, res: Response) {
    const token = await this.login(profile);

    const sessionId = uuidv4();

    await this.cacheManager.set(sessionId, token.accessToken);

    res.cookie(AUTH_COOKIE_NAME, sessionId, {
      httpOnly: true,
      secure: this.configService.nodeEnv !== 'development',
    });

    res.redirect(this.configService.authRedirectUrl);
  }

  async getUserInfo(
    sessionId: string,
  ): Promise<JwtPayload> {
    const userToken =
      await this.cacheManager.get<string>(sessionId);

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
    } catch (error: any) {
      if (error?.name === 'TokenExpiredError') {
        await this.cacheManager.del(sessionId);
        throw AuthException.tokenExpired();
      }

      throw AuthException.invalidToken();
    }
  }
}

