import { Test, TestingModule } from '@nestjs/testing';
import { BadRequestException } from '@nestjs/common';
import { SystemController } from './system.controller';
import {
  DEFENSE_SERVICE_TOKEN,
  IDefenseService,
} from '../defense/defense.constants';
import { DatabaseService } from '../../database/database.service';
import { DynamicRateLimitGuard } from '../defense/guards/dynamic-rate-limit.guard';

describe('SystemController', () => {
  let controller: SystemController;
  let mockDefenseService: Partial<IDefenseService>;
  let mockDatabaseService: Partial<DatabaseService>;
  let mockRateLimitGuard: Partial<DynamicRateLimitGuard>;

  beforeEach(async () => {
    mockDefenseService = {
      getStatus: vi.fn().mockReturnValue({
        l3_master: true,
        rate_limit: true,
        auto_block: false,
      }),
      resetFlags: vi.fn().mockReturnValue({
        l3_master: false,
        rate_limit: false,
        auto_block: false,
      }),
    };

    mockDatabaseService = {
      resetDatabase: vi.fn().mockReturnValue({
        clearedTables: ['order_items', 'orders', 'cart_items'],
        users: 5,
        categories: 3,
        products: 6,
        documents: 5,
        cart_items: 2,
      }),
    };

    mockRateLimitGuard = {
      resetRecords: vi.fn(),
      getRecordCount: vi.fn().mockReturnValue(0),
    };

    const module: TestingModule = await Test.createTestingModule({
      controllers: [SystemController],
      providers: [
        { provide: DEFENSE_SERVICE_TOKEN, useValue: mockDefenseService },
        { provide: DatabaseService, useValue: mockDatabaseService },
        { provide: DynamicRateLimitGuard, useValue: mockRateLimitGuard },
      ],
    }).compile();

    controller = module.get<SystemController>(SystemController);
  });

  describe('ping', () => {
    it('returns pong with latency calculation', () => {
      const now = Date.now();
      const res = controller.ping(String(now - 20), 'hello');
      expect(res.status).toBe('success');
      expect(res.message).toBe('pong');
      expect(res.echo).toBe('hello');
      expect(res.latency_ms).toBeGreaterThanOrEqual(20);
    });
  });

  describe('health', () => {
    it('returns online status, defense status, and LAN network metadata', () => {
      const res = controller.health();
      expect(res.status).toBe('online');
      expect(res.defense_status).toBeDefined();
      expect(res.network.host).toBeDefined();
      expect(Array.isArray(res.network.lan_ips)).toBe(true);
    });
  });

  describe('networkPing', () => {
    it('rejects missing host and shell metacharacters', async () => {
      await expect(controller.networkPing('')).rejects.toThrow(BadRequestException);
      await expect(controller.networkPing('127.0.0.1; id')).rejects.toThrow(BadRequestException);
      await expect(controller.networkPing('127.0.0.1 | whoami')).rejects.toThrow(BadRequestException);
    });

    it('allows normal host ping', async () => {
      const res = await controller.networkPing('127.0.0.1');
      expect(res.status).toBe('success');
      expect(res.defense_mode).toBe('SECURED_SANITIZED');
      expect(res.host).toBe('127.0.0.1');
    });
  });

  describe('reset', () => {
    it('resets database, clears rate limits, and resets defense flags', () => {
      const res = controller.reset();
      expect(res.status).toBe('success');
      expect(mockDatabaseService.resetDatabase).toHaveBeenCalled();
      expect(mockRateLimitGuard.resetRecords).toHaveBeenCalled();
      expect(mockDefenseService.resetFlags).toHaveBeenCalled();
      expect(res.reset_summary.rate_limit_cleared).toBe(true);
    });
  });
});
