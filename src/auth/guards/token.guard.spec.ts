import { ExecutionContext, HttpException } from '@nestjs/common';
import { TokenGuard } from './token.guard';
import { AuthService } from '../services/auth.service';
import { Request } from 'express';
import { JwtPayload } from '../interfaces/jwt-payload.interface';

interface MockRequest extends Partial<Request> {
  cookies?: Record<string, string>;
  headers: Record<string, string | undefined>;
  user?: JwtPayload;
  sessionId?: string;
}

describe('TokenGuard', () => {
  let guard: TokenGuard;
  let authService: {
    getUserInfo: jest.Mock<Promise<JwtPayload>, [string]>;
  };

  const mockUser: JwtPayload = {
    id: 'user-123',
    email: 'test@example.com',
  };

  beforeEach(() => {
    authService = {
      getUserInfo: jest
        .fn<Promise<JwtPayload>, [string]>()
        .mockResolvedValue(mockUser),
    };

    guard = new TokenGuard(authService as unknown as AuthService);
  });

  const createMockContext = (req: MockRequest): ExecutionContext => {
    return {
      switchToHttp: () => ({
        getRequest: () => req as Request,
      }),
    } as unknown as ExecutionContext;
  };

  it('should activate and attach user when session ID is present in req.cookies', async () => {
    const req: MockRequest = {
      cookies: { AUTH_TOKEN: 'session-cookie-123' },
      headers: {},
    };
    const context = createMockContext(req);

    const canActivate = await guard.canActivate(context);

    expect(canActivate).toBe(true);
    expect(authService.getUserInfo).toHaveBeenCalledWith('session-cookie-123');
    expect(req.user).toEqual(mockUser);
  });

  it('should activate when session ID is present in req.headers.cookie string', async () => {
    const req: MockRequest = {
      headers: {
        cookie: 'foo=bar; AUTH_TOKEN=header-cookie-456; baz=qux',
      },
    };
    const context = createMockContext(req);

    const canActivate = await guard.canActivate(context);

    expect(canActivate).toBe(true);
    expect(authService.getUserInfo).toHaveBeenCalledWith('header-cookie-456');
    expect(req.user).toEqual(mockUser);
  });

  it('should fallback to auth_token header when cookie is missing', async () => {
    const req: MockRequest = {
      headers: {
        auth_token: 'header-token-789',
      },
    };
    const context = createMockContext(req);

    const canActivate = await guard.canActivate(context);

    expect(canActivate).toBe(true);
    expect(authService.getUserInfo).toHaveBeenCalledWith('header-token-789');
  });

  it('should throw HttpException 401 when no session ID is provided', async () => {
    const req: MockRequest = {
      headers: {},
    };
    const context = createMockContext(req);

    await expect(guard.canActivate(context)).rejects.toThrow(HttpException);
  });
});
