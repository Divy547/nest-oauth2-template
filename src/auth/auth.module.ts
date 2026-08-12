import { Module } from '@nestjs/common';

import { JwtModule } from '@nestjs/jwt';

import { AuthController } from './controllers/auth.controller';
import { GoogleStrategy } from './strategies/google/google.strategy';
import { ConfigModule } from '../config/config.module';
import { GithubStrategy } from './strategies/github/github.strategy';
import { AuthService } from './services/auth.service';
import { RefreshTokenService } from './services/refresh-token.service';
import { ConfigService } from '../config/services/config.service';
// import { UserRepository } from './repositories/user.repository';
import { UsersModule } from 'src/user/user.module';

@Module({
  controllers: [AuthController],
  providers: [GoogleStrategy, GithubStrategy, AuthService, RefreshTokenService],
  exports: [AuthService, RefreshTokenService],
  imports: [
    ConfigModule,
    UsersModule,
    // TypeOrmModule.forFeature([User]),
    JwtModule.registerAsync({
      useFactory: (configService: ConfigService) => ({
        global: true,
        secret: configService.jwtSecret,
        signOptions: { expiresIn: '15m' },
      }),
      inject: [ConfigService],
      imports: [ConfigModule],
    }),
  ],
})
export class AuthModule {}
