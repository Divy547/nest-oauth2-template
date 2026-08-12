import { Test, TestingModule } from '@nestjs/testing';
import { AuthController } from './auth.controller';
import { ConfigService } from '../../config/services/config.service';
import { Request, Response } from 'express';
import { OAuthProfile } from '../interfaces/oauth-profile.interface';
import { AuthService } from '../services/auth.service';

describe('auth/controllers/auth-controller', () => {
  let controller: AuthController;
  let authService: AuthService;

  beforeEach(async () => {
    const mockConfigService = {
      authRedirectUrl: 'http://localhost:3000/redirect',
    };

    const module: TestingModule = await Test.createTestingModule({
      controllers: [AuthController],
      providers: [
        { provide: ConfigService, useValue: mockConfigService },
        {
          provide: AuthService,
          useValue: {
            redirectToAuthUrl: jest.fn(),
            logout: jest.fn(),
            refresh: jest.fn(),
          },
        },
      ],
    }).compile();

    controller = module.get<AuthController>(AuthController);
    authService = module.get<AuthService>(AuthService);
  });

  it('should be defined', () => {
    expect(controller).toBeDefined();
  });

  describe('googleAuthRedirect', () => {
    it('should pass Google OAuth profile to redirectToAuthUrl', async () => {
      const mockProfile: OAuthProfile = {
        provider: 'GOOGLE',
        providerId: 'google-123',
        email: 'google@example.com',
        firstName: 'Google',
        lastName: 'User',
        picture: 'pic.jpg',
      };
      const req = { user: mockProfile } as unknown as Request;
      const res = {
        redirect: jest.fn(),
      } as unknown as Response;

      await controller.googleAuthRedirect(req, res);

      // eslint-disable-next-line @typescript-eslint/unbound-method
      expect(authService.redirectToAuthUrl).toHaveBeenCalledWith(
        mockProfile,
        res,
      );
    });
  });

  describe('githubAuthRedirect', () => {
    it('should pass GitHub OAuth profile to redirectToAuthUrl', async () => {
      const mockProfile: OAuthProfile = {
        provider: 'GITHUB',
        providerId: 'github-456',
        email: 'github@example.com',
        firstName: 'GitHub',
        lastName: 'User',
        picture: 'pic.jpg',
      };
      const req = { user: mockProfile } as unknown as Request;
      const res = {
        redirect: jest.fn(),
      } as unknown as Response;

      await controller.githubAuthRedirect(req, res);

      // eslint-disable-next-line @typescript-eslint/unbound-method
      expect(authService.redirectToAuthUrl).toHaveBeenCalledWith(
        mockProfile,
        res,
      );
    });
  });

  describe('refresh', () => {
    it('should call authService.refresh with request and response', async () => {
      const req = {
        cookies: { REFRESH_TOKEN: 'raw-refresh-token' },
      } as unknown as Request;
      const res = {
        cookie: jest.fn(),
      } as unknown as Response;

      (authService.refresh as jest.Mock).mockResolvedValueOnce({
        message: 'Token refreshed successfully',
      });

      const result = await controller.refresh(req, res);

      // eslint-disable-next-line @typescript-eslint/unbound-method
      expect(authService.refresh).toHaveBeenCalledWith(req, res);
      expect(result).toEqual({ message: 'Token refreshed successfully' });
    });
  });

  describe('logout', () => {
    it('should call authService.logout with sessionId and response', async () => {
      const mockSessionId = 'test-session-123';
      const req = { sessionId: mockSessionId } as unknown as Request;
      const res = {
        clearCookie: jest.fn(),
      } as unknown as Response;

      await controller.logout(req, res);

      // eslint-disable-next-line @typescript-eslint/unbound-method
      expect(authService.logout).toHaveBeenCalledWith(mockSessionId, res);
    });
  });
});
