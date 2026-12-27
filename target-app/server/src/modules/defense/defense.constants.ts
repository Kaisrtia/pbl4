export interface DefenseFlags {
  l3_master: boolean;
  rate_limit: boolean;
  auto_block?: boolean;
}

export interface IDefenseService {
  getStatus(): DefenseFlags;
  toggleMaster(): boolean;
  toggleFlag(flag: keyof Omit<DefenseFlags, 'l3_master'>): boolean;
  setFlags(flags: Partial<DefenseFlags>): DefenseFlags;
  resetFlags(): DefenseFlags;
  isRateLimitEnabled(): boolean;
  isAutoBlockEnabled(): boolean;
}

export const DEFENSE_SERVICE_TOKEN = 'IDefenseService';
