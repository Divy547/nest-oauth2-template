import { ThrottlerModuleOptions } from '@nestjs/throttler';

export const throttlerConfig: ThrottlerModuleOptions = {
  throttlers: [
    {
      ttl: Number(process.env.THROTTLER_TTL || 60000),
      limit: Number(process.env.THROTTLER_LIMIT || 10),
    },
  ],
};
