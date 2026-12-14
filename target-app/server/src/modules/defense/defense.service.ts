import { Injectable, Logger } from '@nestjs/common';
import { DefenseFlags, IDefenseService } from './defense.constants';
import { envConfig } from '../../config/env.config';

@Injectable()
export class DefenseService implements IDefenseService {
  private readonly logger = new Logger(DefenseService.name);

  private flags: DefenseFlags = {
    l3_master: envConfig.initialDefense.l3Master,
    anti_sqli: envConfig.initialDefense.antiSqli,
    rate_limit: envConfig.initialDefense.rateLimit,
    input_sanitization: envConfig.initialDefense.inputSanitization,
    auto_block: envConfig.initialDefense.autoBlock,
  };

  getStatus(): DefenseFlags {
    return { ...this.flags };
  }

  toggleMaster(): boolean {
    const newState = !this.flags.l3_master;
    this.flags.l3_master = newState;
    // Khi bật/tắt master, đồng bộ 3 khiên cốt lõi L3 (auto_block điều khiển độc lập)
    this.flags.anti_sqli = newState;
    this.flags.rate_limit = newState;
    this.flags.input_sanitization = newState;

    this.logger.log(
      `[DEFENSE MASTER] L3 Shield toggled to: ${newState ? 'SECURED (ON)' : 'VULNERABLE (OFF)'}`,
    );
    return newState;
  }

  toggleFlag(flag: keyof Omit<DefenseFlags, 'l3_master'>): boolean {
    if (flag in this.flags) {
      this.flags[flag] = !this.flags[flag];
      if (flag !== 'auto_block') {
        this.flags.l3_master =
          this.flags.anti_sqli &&
          this.flags.rate_limit &&
          this.flags.input_sanitization;
      }
      this.logger.log(
        `[DEFENSE TOGGLE] Flag [${flag}] set to: ${this.flags[flag]}`,
      );
      return Boolean(this.flags[flag]);
    }
    return false;
  }

  setFlags(newFlags: Partial<DefenseFlags>): DefenseFlags {
    this.flags = {
      ...this.flags,
      ...newFlags,
    };
    this.logger.log(
      `[DEFENSE UPDATE] Flags updated: ${JSON.stringify(this.flags)}`,
    );
    return this.getStatus();
  }

  resetFlags(): DefenseFlags {
    this.flags = {
      l3_master: envConfig.initialDefense.l3Master,
      anti_sqli: envConfig.initialDefense.antiSqli,
      rate_limit: envConfig.initialDefense.rateLimit,
      input_sanitization: envConfig.initialDefense.inputSanitization,
      auto_block: envConfig.initialDefense.autoBlock,
    };
    this.logger.log(
      `[DEFENSE RESET] Flags reset to initial defaults: ${JSON.stringify(this.flags)}`,
    );
    return this.getStatus();
  }

  isAntiSqliEnabled(): boolean {
    return this.flags.l3_master || this.flags.anti_sqli;
  }

  isRateLimitEnabled(): boolean {
    return this.flags.l3_master || this.flags.rate_limit;
  }

  isSanitizationEnabled(): boolean {
    return this.flags.l3_master || this.flags.input_sanitization;
  }

  isAutoBlockEnabled(): boolean {
    return Boolean(this.flags.auto_block);
  }
}
