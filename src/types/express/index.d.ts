import { JwtPayload } from '../../auth/interfaces/jwt-payload.interface';
import { OAuthProfile } from '../../auth/interfaces/oauth-profile.interface';

declare global {
  namespace Express {
    interface User extends JwtPayload, Partial<OAuthProfile> {}
    interface Request {
      sessionId?: string;
    }
  }
}

export {};
