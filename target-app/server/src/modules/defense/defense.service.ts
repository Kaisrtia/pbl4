import { Injectable, Logger } from '@nestjs/common';
import { DefenseFlags, IDefenseService } from './defense.constants';
import { envConfig } from '../../config/env.config';

@Injectable()
export class DefenseService implements IDefenseService {
  private readonly logger = new Logger(DefenseService.name);

  private flags: DefenseFlags = {
    l3_master: envConfig.initialDefense.l3Master,
    rate_limit: envConfig.initialDefense.rateLimit,
    auto_block: envConfig.initialDefense.autoBlock,
  };

  getStatus(): DefenseFlags {
    return { ...this.flags };
  }

  toggleMaster(): boolean {
    const newState = !this.flags.l3_master;
    this.flags.l3_master = newState;
    this.flags.rate_limit = newState;
    this.logger.log(
      `[DEFENSE MASTER] L3 Shield toggled to: ${newState ? 'SECURED (ON)' : 'VULNERABLE (OFF)'}`,
    );
    return newState;
  }

  toggleFlag(flag: keyof Omit<DefenseFlags, 'l3_master'>): boolean {
    if (flag in this.flags) {
      this.flags[flag] = !this.flags[flag];
      if (flag === 'rate_limit') {
        this.flags.l3_master = this.flags.rate_limit;
      }
      this.logger.log(`[DEFENSE TOGGLE] Flag [${flag}] set to: ${this.flags[flag]}`);
      return Boolean(this.flags[flag]);
    }
    return false;
  }

  setFlags(newFlags: Partial<DefenseFlags>): DefenseFlags {
    this.flags = { ...this.flags, ...newFlags };
    if (typeof newFlags.l3_master === 'boolean' && newFlags.rate_limit === undefined) {
      this.flags.rate_limit = newFlags.l3_master;
    } else if (typeof newFlags.rate_limit === 'boolean' && newFlags.l3_master === undefined) {
      this.flags.l3_master = newFlags.rate_limit;
    }
    this.logger.log(`[DEFENSE UPDATE] Flags updated: ${JSON.stringify(this.flags)}`);
    return this.getStatus();
  }

  resetFlags(): DefenseFlags {
    this.flags = {
      l3_master: envConfig.initialDefense.l3Master,
      rate_limit: envConfig.initialDefense.rateLimit,
      auto_block: envConfig.initialDefense.autoBlock,
    };
    this.logger.log(`[DEFENSE RESET] Flags reset to defaults: ${JSON.stringify(this.flags)}`);
    return this.getStatus();
  }

  isRateLimitEnabled(): boolean {
    return this.flags.l3_master || this.flags.rate_limit;
  }

  isAutoBlockEnabled(): boolean {
    return Boolean(this.flags.auto_block);
  }
}
