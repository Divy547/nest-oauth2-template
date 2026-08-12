import { Injectable, OnModuleInit } from '@nestjs/common';
import { PrismaClient } from 'generated/prisma/client';
import { PrismaPg } from '@prisma/adapter-pg';

import { Pool } from 'pg';
import { ConfigService } from '@nestjs/config';

@Injectable()
export class PrismaService extends PrismaClient implements OnModuleInit {
  constructor(config: ConfigService) {
    const dbUrl =
      config.get<string>('DATABASE_URL') ||
      `postgresql://${config.get<string>('DATABASE_USER') || 'postgres'}:${config.get<string>('DATABASE_PASSWORD') || 'postgres'}@${config.get<string>('DATABASE_HOST') || 'localhost'}:${config.get<number | string>('DATABASE_PORT') || 5434}/${config.get<string>('DATABASE_NAME') || 'nest_oauth'}?schema=public`;

    const pool = new Pool({
      connectionString: dbUrl,
    });

    const adapter = new PrismaPg(pool);

    super({
      adapter,
    });
  }

  async onModuleInit() {
    await this.$connect();
  }

  cleanDb() {}
}
