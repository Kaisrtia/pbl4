import {
  Controller,
  Get,
  Post,
  Delete,
  Body,
  Inject,
  Optional,
  HttpCode,
  HttpStatus,
  BadRequestException,
} from '@nestjs/common';
import { ApiTags, ApiOperation, ApiResponse, ApiBody } from '@nestjs/swagger';
import {
  DEFENSE_SERVICE_TOKEN,
  IDefenseService,
  DefenseFlags,
} from './defense.constants';
import { getL7RuleCatalog } from '../../common/rules/l7-rule-matcher';
import { IpBlocklistService } from './ip-blocklist.service';
import { ReportsService } from '../reports/reports.service';

@ApiTags('Defense')
@Controller('defense')
export class DefenseController {
  constructor(
    @Inject(DEFENSE_SERVICE_TOKEN)
    private readonly defenseService: IDefenseService,
    private readonly ipBlocklistService: IpBlocklistService,
    @Optional()
    private readonly reportsService?: ReportsService,
  ) {}

  @Get('status')
  @ApiOperation({
    summary: 'Lấy trạng thái Khiên L3 hiện tại',
    description:
      'Trả về trạng thái của Master Shield L3, rate_limit và auto_block.',
  })
  @ApiResponse({ status: 200, description: 'Lấy trạng thái thành công' })
  getStatus() {
    return {
      status: 'success',
      flags: this.defenseService.getStatus(),
      timestamp: new Date().toISOString(),
    };
  }

  @Get('rules')
  @ApiOperation({
    summary: 'Lấy danh mục tập luật phát hiện tầng ứng dụng L7 (Task F2-T3)',
    description:
      'Trả về toàn bộ danh sách Rule ID, ngưỡng phát hiện, mức độ nghiêm trọng và khiên tương ứng của L7RuleMatcher.',
  })
  @ApiResponse({ status: 200, description: 'Lấy danh mục luật L7 thành công' })
  getRules() {
    const rules = getL7RuleCatalog();
    return {
      status: 'success',
      layer: 'L7_APPLICATION',
      total_rules: rules.length,
      rules,
      timestamp: new Date().toISOString(),
    };
  }

  @Post('toggle')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Bật / Tắt Khiên L3 (Nút Lab Control)',
    description:
      'Gửi body rỗng `{}` để đảo Master L3 (rate_limit), hoặc gửi `{ "flag": "rate_limit" | "auto_block" }` để đảo riêng 1 cờ.',
  })
  @ApiBody({
    required: false,
    schema: {
      type: 'object',
      properties: {
        flag: {
          type: 'string',
          enum: ['rate_limit', 'auto_block'],
          description:
            'Cờ con muốn toggle riêng (bỏ trống để toggle Master L3)',
        },
      },
    },
  })
  @ApiResponse({
    status: 200,
    description: 'Đã đảo trạng thái khiên thành công',
  })
  toggle(@Body() body: { flag?: keyof Omit<DefenseFlags, 'l3_master'> }) {
    if (body && body.flag) {
      const newState = this.defenseService.toggleFlag(body.flag);
      if (newState && body.flag === 'rate_limit') {
        this.reportsService?.relieveOverloadOnMitigation();
      }
      return {
        status: 'success',
        message: `Đã đảo trạng thái khiên [${body.flag}] thành ${newState}`,
        current_state: this.defenseService.getStatus(),
      };
    }

    // Mặc định toggle toàn bộ L3 master
    const masterState = this.defenseService.toggleMaster();
    if (masterState) {
      this.reportsService?.relieveOverloadOnMitigation();
    }
    return {
      status: 'success',
      message: `Đã đảo trạng thái Khiên L3 (Master) thành ${masterState ? 'BẬT (SECURED)' : 'TẮT (VULNERABLE)'}`,
      current_state: this.defenseService.getStatus(),
    };
  }

  @Post('set')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({ summary: 'Gán trạng thái cụ thể cho các cờ phòng thủ' })
  @ApiResponse({ status: 200, description: 'Cập nhật cờ thành công' })
  setFlags(@Body() flags: Partial<DefenseFlags>) {
    const updated = this.defenseService.setFlags(flags);
    if (updated.l3_master || updated.rate_limit) {
      this.reportsService?.relieveOverloadOnMitigation();
    }
    return {
      status: 'success',
      current_state: updated,
    };
  }

  @Get('blocklist')
  @ApiOperation({
    summary: 'Lấy danh sách IP đang bị chặn tại tầng ứng dụng L7 (Task F3-T3)',
  })
  @ApiResponse({ status: 200, description: 'Lấy danh sách IP bị chặn thành công' })
  getBlocklist() {
    const blocked = this.ipBlocklistService.listBlocked();
    return {
      status: 'success',
      layer: 'L7_APPLICATION',
      auto_block_enabled: this.defenseService.isAutoBlockEnabled(),
      config: this.ipBlocklistService.getConfig(),
      total_blocked: blocked.length,
      blocked_ips: blocked,
      timestamp: new Date().toISOString(),
    };
  }

  @Post('blocklist/block')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Chặn thủ công một địa chỉ IP tại tầng ứng dụng L7 (Manual IP Ban)',
  })
  @ApiBody({
    schema: {
      type: 'object',
      required: ['ip'],
      properties: {
        ip: { type: 'string', example: '192.168.1.66' },
        reason: { type: 'string', example: 'Manual block from God-View Monitor' },
        duration_ms: { type: 'number', nullable: true, example: 60000 },
      },
    },
  })
  blockIp(
    @Body()
    body: {
      ip?: string;
      mode?: 'AUTO' | 'MANUAL';
      rule_id?: string;
      reason?: string;
      duration_ms?: number | null;
    },
  ) {
    if (!body?.ip || !String(body.ip).trim()) {
      throw new BadRequestException('Vui lòng cung cấp địa chỉ IP cần chặn');
    }
    const mode = body.mode === 'AUTO' ? 'AUTO' : 'MANUAL';
    const entry = this.ipBlocklistService.blockIp(body.ip, {
      mode,
      ruleId: body.rule_id,
      reason: body.reason || 'Manual IP ban via Defense API',
      durationMs: body.duration_ms ?? null,
    });
    return {
      status: 'success',
      message: `Đã chặn IP ${entry.ip} tại tầng ứng dụng L7`,
      entry,
      total_blocked: this.ipBlocklistService.listBlocked().length,
    };
  }

  @Post('blocklist/unblock')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Gỡ chặn một địa chỉ IP tại tầng ứng dụng L7',
  })
  unblockIp(@Body() body: { ip?: string }) {
    if (!body?.ip || !String(body.ip).trim()) {
      throw new BadRequestException('Vui lòng cung cấp địa chỉ IP cần gỡ chặn');
    }
    const removed = this.ipBlocklistService.unblockIp(body.ip);
    return {
      status: 'success',
      removed,
      ip: body.ip,
      total_blocked: this.ipBlocklistService.listBlocked().length,
    };
  }

  @Delete('blocklist')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Xóa toàn bộ danh sách IP bị chặn tại tầng ứng dụng L7',
  })
  clearBlocklist() {
    const result = this.ipBlocklistService.reset();
    return {
      status: 'success',
      ...result,
      timestamp: new Date().toISOString(),
    };
  }
}
