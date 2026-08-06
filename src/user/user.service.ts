import { Injectable } from '@nestjs/common';

import { Provider } from 'generated/prisma/enums';
import { User } from 'generated/prisma/client';
import { PrismaService } from 'src/prisma/prisma.service';
import { OAuthProfile } from 'src/auth/interfaces/oauth-profile.interface';

@Injectable()
export class UsersService {
  constructor(private readonly prisma: PrismaService) {}

  async findOrCreateOAuthUser(profile: OAuthProfile): Promise<User> {
    // 1. Existing OAuth account?
    const existingAccount = await this.prisma.account.findUnique({
      where: {
        provider_providerAccountId: {
          provider: profile.provider,
          providerAccountId: profile.providerId,
        },
      },
      include: {
        user: true,
      },
    });

    if (existingAccount) {
      return existingAccount.user;
    }

    // 2. Existing email?
    let user = await this.prisma.user.findUnique({
      where: {
        email: profile.email,
      },
    });

    // 3. Create user if needed
    if (!user) {
      user = await this.prisma.user.create({
        data: {
          email: profile.email,
          firstName: profile.firstName,
          lastName: profile.lastName,
          picture: profile.picture,
        },
      });
    }

    // 4. Link OAuth account
    await this.prisma.account.create({
      data: {
        provider: profile.provider,
        providerAccountId: profile.providerId,
        userId: user.id,
      },
    });

    return user;
  }
}