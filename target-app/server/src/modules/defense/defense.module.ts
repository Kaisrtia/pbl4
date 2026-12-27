import { Module, Global } from '@nestjs/common';
import { DefenseService } from './defense.service';
import { DefenseController } from './defense.controller';
import { DEFENSE_SERVICE_TOKEN } from './defense.constants';
import { DynamicRateLimitGuard } from './guards/dynamic-rate-limit.guard';
import { IpBlocklistService } from './ip-blocklist.service';
import { L7IpBlockGuard } from './guards/l7-ip-block.guard';

@Global()
@Module({
  controllers: [DefenseController],
  providers: [
    {
      provide: DEFENSE_SERVICE_TOKEN,
      useClass: DefenseService,
    },
    DefenseService,
    DynamicRateLimitGuard,
    IpBlocklistService,
    L7IpBlockGuard,
  ],
  exports: [
    DEFENSE_SERVICE_TOKEN,
    DefenseService,
    DynamicRateLimitGuard,
    IpBlocklistService,
    L7IpBlockGuard,
  ],
})
export class DefenseModule {}
