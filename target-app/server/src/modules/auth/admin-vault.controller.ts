import { Controller, Get, Req, Res, UseGuards } from '@nestjs/common';
import { ApiBearerAuth, ApiTags } from '@nestjs/swagger';
import type { Response } from 'express';
import { createHash } from 'crypto';
import { DatabaseService } from '../../database/database.service';
import { JwtAuthGuard } from './guards/jwt-auth.guard';
import { AdminRoleGuard } from './guards/admin-role.guard';

@ApiTags('Admin Vault')
@Controller('admin')
export class AdminVaultController {
  constructor(private readonly db: DatabaseService) {}

  @Get('vault')
  @UseGuards(JwtAuthGuard, AdminRoleGuard)
  @ApiBearerAuth()
  getVault(@Req() req: any, @Res({ passthrough: true }) res: Response) {
    const authHeader = String(req?.headers?.authorization || '');
    const [scheme, rawBearerToken] = authHeader.split(' ');
    const tokenFingerprint =
      scheme === 'Bearer' && rawBearerToken
        ? createHash('sha256')
            .update(rawBearerToken)
            .digest('hex')
            .slice(0, 16)
        : 'unknown';

    const rawAuthMethod = req?.user?.auth_method;
    const authMethod: 'SQLI_BYPASS' | 'PASSWORD' | 'UNKNOWN' =
      rawAuthMethod === 'SQLI_BYPASS' || rawAuthMethod === 'PASSWORD'
        ? rawAuthMethod
        : 'UNKNOWN';

    res.setHeader('X-Auth-Method', authMethod);
    res.setHeader('X-Privileged-Access', 'ADMIN_VAULT');

    const versionRows = this.db.query<{ version: string }>(
      'SELECT sqlite_version() as version',
    );
    const version = versionRows[0]?.version || 'unknown';

    const tableRows = this.db.query<{ name: string }>(
      "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name ASC",
    );
    const tables = tableRows.map((row) => {
      const safeName = String(row.name).replace(/"/g, '""');
      const countRows = this.db.query<{ count: number }>(
        `SELECT COUNT(*) as count FROM "${safeName}"`,
      );
      return {
        name: row.name,
        row_count: countRows[0]?.count ?? 0,
      };
    });

    const userRows = this.db.query<{
      id: number;
      username: string;
      password: string;
      role: string;
      email: string;
    }>('SELECT id, username, password, role, email FROM users ORDER BY id ASC');

    const users_masked = userRows.map((u) => {
      const raw = String(u.password ?? '');
      const password_masked =
        raw.length <= 6 ? '***' : `${raw.slice(0, 3)}***${raw.slice(-3)}`;
      return {
        id: u.id,
        username: u.username,
        password_masked,
        role: u.role,
        email: u.email,
      };
    });

    const confidential_documents = this.db.query<{
      id: number;
      title: string;
      file_name: string;
      file_size_kb: number;
    }>(
      'SELECT id, title, file_name, file_size_kb FROM documents WHERE is_confidential = 1 ORDER BY id ASC',
    );

    const envRows = this.db.query<{
      env_key: string;
      env_value: string;
      category: string;
      is_sensitive: number;
    }>(
      'SELECT env_key, env_value, category, is_sensitive FROM lab_db_env ORDER BY id ASC',
    );

    const entries = envRows.map((row) => {
      const isSensitive = Boolean(row.is_sensitive);
      const entry: {
        env_key: string;
        env_value: string;
        category: string;
        is_sensitive: boolean;
        sha256_fingerprint?: string;
      } = {
        env_key: row.env_key,
        env_value: row.env_value,
        category: row.category,
        is_sensitive: isSensitive,
      };
      if (isSensitive) {
        entry.sha256_fingerprint = createHash('sha256')
          .update(`${row.env_key}=${row.env_value}`)
          .digest('hex')
          .slice(0, 16);
      }
      return entry;
    });

    const raw_preview = [
      '# SYNTHETIC LAB MOCK DB CONFIG (NO REAL SECRETS)',
      ...envRows.map((row) => `${row.env_key}=${row.env_value}`),
    ].join('\n');

    return {
      status: 'success',
      verified_session: {
        user_id: req.user.sub,
        username: req.user.username,
        role: req.user.role,
        auth_method: authMethod,
        token_fingerprint: tokenFingerprint,
        verified_by: 'JwtAuthGuard+AdminRoleGuard',
        accessed_at: new Date().toISOString(),
      },
      database: {
        engine: 'SQLite3 (WAL)',
        version,
        tables,
        users_masked,
        confidential_documents,
      },
      mock_db_env: {
        source: 'sqlite:lab_db_env (synthetic lab fixture)',
        entries,
        raw_preview,
      },
    };
  }

  @Get('vault/env-file')
  @UseGuards(JwtAuthGuard, AdminRoleGuard)
  @ApiBearerAuth()
  getVaultEnvFile(
    @Req() req: any,
    @Res({ passthrough: true }) res: Response,
  ): string {
    const rawAuthMethod = req?.user?.auth_method;
    const authMethod: 'SQLI_BYPASS' | 'PASSWORD' | 'UNKNOWN' =
      rawAuthMethod === 'SQLI_BYPASS' || rawAuthMethod === 'PASSWORD'
        ? rawAuthMethod
        : 'UNKNOWN';

    const envRows = this.db.query<{ env_key: string; env_value: string }>(
      'SELECT env_key, env_value FROM lab_db_env ORDER BY id ASC',
    );

    const content = [
      '# SYNTHETIC LAB MOCK DB CONFIG (NO REAL SECRETS)',
      ...envRows.map((row) => `${row.env_key}=${row.env_value}`),
    ].join('\n');

    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.setHeader(
      'Content-Disposition',
      'attachment; filename="lab-db-mock.env"',
    );
    res.setHeader('X-Auth-Method', authMethod);
    res.setHeader('X-Privileged-Access', 'ADMIN_VAULT_FILE');

    return content;
  }
}
