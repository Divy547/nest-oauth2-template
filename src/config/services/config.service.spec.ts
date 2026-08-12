import { Test, TestingModule } from '@nestjs/testing';
import { ConfigService } from './config.service';
import { ConfigService as NestConfigService } from '@nestjs/config';

describe('ConfigService', () => {
  let service: ConfigService;
  let nestConfigService: { get: jest.Mock };

  beforeEach(async () => {
    nestConfigService = {
      get: jest.fn(),
    };

    const mockLogger = {
      warn: jest.fn(),
      error: jest.fn(),
    };

    const module: TestingModule = await Test.createTestingModule({
      providers: [
        ConfigService,
        {
          provide: NestConfigService,
          useValue: nestConfigService,
        },
        {
          provide: 'PinoLogger:ConfigService',
          useValue: mockLogger,
        },
      ],
    }).compile();

    service = module.get<ConfigService>(ConfigService);
  });

  it('should be defined', () => {
    expect(service).toBeDefined();
  });

  describe('throttlerConfig', () => {
    it('should return default throttler configuration when environment variables are not set', () => {
      nestConfigService.get.mockReturnValue(undefined);

      expect(service.throttlerConfig).toEqual({
        ttl: 60000,
        limit: 10,
      });
    });
  });

  describe('throttlerStrictConfig', () => {
    it('should return strict throttler configuration when environment variables are not set', () => {
      nestConfigService.get.mockReturnValue(undefined);

      expect(service.throttlerStrictConfig).toEqual({
        ttl: 60000,
        limit: 5,
      });
    });
  });
});
