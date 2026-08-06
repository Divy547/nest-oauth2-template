import { Controller, Get, Req, Res, UseGuards } from '@nestjs/common';

import { GoogleGuard } from '../guards/google.guard';
import { Request, Response } from 'express';
import { GithubGuard } from '../guards/github.guard';
import { AuthService } from '../services/auth.service';
import { TokenGuard } from '../guards/token.guard';

@Controller('auth')
export class AuthController {
  constructor(private readonly authService: AuthService) {}

  @Get('google')
  @UseGuards(GoogleGuard)
  register() {}

  @Get('google/redirect')
  @UseGuards(GoogleGuard)
  googleAuthRedirect(@Req() req: Request, @Res() res: Response) {
    return this.authService.redirectToAuthUrl(req, res);
  }

  @Get('github')
  @UseGuards(GithubGuard)
  githubRegister() {}

  @Get('github/redirect')
  @UseGuards(GithubGuard)
  githubAuthRedirect(@Req() req: Request, @Res() res: Response) {
    return this.authService.redirectToAuthUrl(req, res);
  }

  @Get('profile')
  @UseGuards(TokenGuard)
  profile(@Req() req: Request) {
    return req.user;
  }
}
