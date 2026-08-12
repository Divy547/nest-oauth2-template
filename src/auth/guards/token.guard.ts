import {
  CanActivate,
  ExecutionContext,
  HttpException,
  HttpStatus,
  Injectable,
} from '@nestjs/common';
import { Request } from 'express';

import { AUTH_COOKIE_NAME, AUTH_HEADER_NAME } from '../constants/cookie';
import { AuthService } from '../services/auth.service';

@Injectable()
export class TokenGuard implements CanActivate {
  constructor(private readonly authService: AuthService) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const request = context.switchToHttp().getRequest<Request>();

    const sessionId = this.extractSessionId(request);

    if (!sessionId) {
      throw new HttpException(
        'There is no session ID provided',
        HttpStatus.UNAUTHORIZED,
      );
    }

    const user = await this.authService.getUserInfo(sessionId);

    request.user = user;
    request.sessionId = sessionId;

    return true;
  }

  private extractSessionId(request: Request): string | undefined {
    const reqCookies = request.cookies as Record<string, string> | undefined;
    if (reqCookies?.[AUTH_COOKIE_NAME]) {
      return reqCookies[AUTH_COOKIE_NAME];
    }

    const cookieHeader = request.headers.cookie;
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

      if (cookies[AUTH_COOKIE_NAME]) {
        return cookies[AUTH_COOKIE_NAME];
      }
    }

    const headerValue = request.headers[AUTH_HEADER_NAME];
    if (typeof headerValue === 'string') {
      return headerValue;
    }

    return undefined;
  }
}
