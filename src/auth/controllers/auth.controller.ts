import {
  Controller,
  Get,
  HttpCode,
  HttpStatus,
  Post,
  Req,
  Res,
  UseGuards,
} from '@nestjs/common';
import { Throttle } from '@nestjs/throttler';

import { GoogleGuard } from '../guards/google.guard';
import { Request, Response } from 'express';
import { GithubGuard } from '../guards/github.guard';
import { AuthService } from '../services/auth.service';
import { TokenGuard } from '../guards/token.guard';

import { OAuthProfile } from '../interfaces/oauth-profile.interface';

@Controller('auth')
export class AuthController {
  constructor(private readonly authService: AuthService) {}

  @Get('google')
  @UseGuards(GoogleGuard)
  @Throttle({
    default: {
      limit: Number(process.env.THROTTLER_STRICT_LIMIT || 5),
      ttl: Number(process.env.THROTTLER_STRICT_TTL || 60000),
    },
  })
  register() {}

  @Get('google/redirect')
  @UseGuards(GoogleGuard)
  googleAuthRedirect(@Req() req: Request, @Res() res: Response) {
    return this.authService.redirectToAuthUrl(req.user as OAuthProfile, res);
  }

  @Get('github')
  @UseGuards(GithubGuard)
  @Throttle({
    default: {
      limit: Number(process.env.THROTTLER_STRICT_LIMIT || 5),
      ttl: Number(process.env.THROTTLER_STRICT_TTL || 60000),
    },
  })
  githubRegister() {}

  @Get('github/redirect')
  @UseGuards(GithubGuard)
  githubAuthRedirect(@Req() req: Request, @Res() res: Response) {
    return this.authService.redirectToAuthUrl(req.user as OAuthProfile, res);
  }

  @Get('profile')
  @UseGuards(TokenGuard)
  profile(@Req() req: Request) {
    return req.user;
  }

  @Post('refresh')
  @HttpCode(HttpStatus.OK)
  @Throttle({
    default: {
      limit: Number(process.env.THROTTLER_STRICT_LIMIT || 5),
      ttl: Number(process.env.THROTTLER_STRICT_TTL || 60000),
    },
  })
  refresh(@Req() req: Request, @Res({ passthrough: true }) res: Response) {
    return this.authService.refresh(req, res);
  }

  @Post('logout')
  @HttpCode(HttpStatus.OK)
  @UseGuards(TokenGuard)
  @Throttle({
    default: {
      limit: Number(process.env.THROTTLER_STRICT_LIMIT || 5),
      ttl: Number(process.env.THROTTLER_STRICT_TTL || 60000),
    },
  })
  logout(@Req() req: Request, @Res({ passthrough: true }) res: Response) {
    const sessionId = req.sessionId!;
    return this.authService.logout(sessionId, res);
  }
}
