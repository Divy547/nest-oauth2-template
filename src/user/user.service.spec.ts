import { Test, TestingModule } from '@nestjs/testing';
import { UsersService } from './user.service';
import { PrismaService } from 'src/prisma/prisma.service';
import { OAuthProfile } from 'src/auth/interfaces/oauth-profile.interface';
import { User } from 'generated/prisma/client';

describe('UsersService', () => {
  let service: UsersService;
  let prisma: {
    account: {
      findUnique: jest.Mock;
      create: jest.Mock;
    };
    user: {
      findUnique: jest.Mock;
      create: jest.Mock;
    };
  };

  const mockProfile: OAuthProfile = {
    provider: 'GOOGLE',
    providerId: 'google-999',
    email: 'oauth@example.com',
    firstName: 'OAuth',
    lastName: 'User',
    picture: 'http://pic.url',
  };

  const mockUser: User = {
    id: 'user-id-999',
    email: 'oauth@example.com',
    firstName: 'OAuth',
    lastName: 'User',
    picture: 'http://pic.url',
    createdAt: new Date(),
    updatedAt: new Date(),
  };

  beforeEach(async () => {
    const mockPrisma = {
      account: {
        findUnique: jest.fn(),
        create: jest.fn(),
      },
      user: {
        findUnique: jest.fn(),
        create: jest.fn(),
      },
    };

    const module: TestingModule = await Test.createTestingModule({
      providers: [
        UsersService,
        { provide: PrismaService, useValue: mockPrisma },
      ],
    }).compile();

    service = module.get<UsersService>(UsersService);
    prisma = mockPrisma;
  });

  it('should return user from existing account if account exists', async () => {
    prisma.account.findUnique.mockResolvedValueOnce({
      id: 'acc-1',
      provider: 'GOOGLE',
      providerAccountId: 'google-999',
      userId: mockUser.id,
      user: mockUser,
    });

    const result = await service.findOrCreateOAuthUser(mockProfile);

    expect(result).toEqual(mockUser);
    expect(prisma.user.findUnique).not.toHaveBeenCalled();
  });

  it('should create new user and link account if user does not exist', async () => {
    prisma.account.findUnique.mockResolvedValueOnce(null);
    prisma.user.findUnique.mockResolvedValueOnce(null);
    prisma.user.create.mockResolvedValueOnce(mockUser);
    prisma.account.create.mockResolvedValueOnce({});

    const result = await service.findOrCreateOAuthUser(mockProfile);

    expect(prisma.user.create).toHaveBeenCalledWith({
      data: {
        email: mockProfile.email,
        firstName: mockProfile.firstName,
        lastName: mockProfile.lastName,
        picture: mockProfile.picture,
      },
    });
    expect(prisma.account.create).toHaveBeenCalledWith({
      data: {
        provider: mockProfile.provider,
        providerAccountId: mockProfile.providerId,
        userId: mockUser.id,
      },
    });
    expect(result).toEqual(mockUser);
  });
});
