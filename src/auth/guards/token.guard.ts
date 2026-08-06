import {
  CanActivate,
  ExecutionContext,
  HttpException,
  HttpStatus,
  Injectable,
} from '@nestjs/common';
import { Request } from 'express';

import { AUTH_HEADER_NAME } from '../constants/cookie';
import { JwtPayload } from '../interfaces/jwt-payload.interface';
import { AuthService } from '../services/auth.service';


@Injectable()
export class TokenGuard implements CanActivate {
  constructor(private readonly authService: AuthService) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const request =
      context.switchToHttp().getRequest<Request>();

    const sessionId = request.headers[
      AUTH_HEADER_NAME
    ] as string | undefined;

    if (!sessionId) {
      throw new HttpException(
        'There is no session ID provided',
        HttpStatus.UNAUTHORIZED,
      );
    }

    const user = await this.authService.getUserInfo(sessionId);

    request.user = user;

    return true;
  }
}