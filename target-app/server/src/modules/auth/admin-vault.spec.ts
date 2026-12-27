import { ExecutionContext, ForbiddenException } from '@nestjs/common';
import { createHash } from 'crypto';
import { AdminRoleGuard } from './guards/admin-role.guard';
import { AdminVaultController } from './admin-vault.controller';
import { DatabaseService } from '../../database/database.service';

const makeContext = (user?: Record<string, any>): ExecutionContext =>
  ({
    switchToHttp: () => ({
      getRequest: () => ({ user }),
    }),
  }) as unknown as ExecutionContext;

describe('AdminRoleGuard', () => {
  const guard = new AdminRoleGuard();

  it('allows access when user role is admin', () => {
    expect(guard.canActivate(makeContext({ role: 'admin', username: 'admin' }))).toBe(true);
  });

  it.each([
    ['user', { role: 'user', username: 'alice' }, 'user'],
    ['guest', { role: 'guest', username: 'guest' }, 'guest'],
    ['missing user', undefined, 'anonymous'],
  ])('throws 403 ForbiddenException for %s', (_label, user, expectedActualRole) => {
    let caught: any;
    try {
      guard.canActivate(makeContext(user));
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(ForbiddenException);
    expect(caught.getStatus()).toBe(403);
    expect(caught.getResponse()).toEqual({
      statusCode: 403,
      error: 'Forbidden',
      message: 'Truy cập bị từ chối: Yêu cầu quyền quản trị viên (role=admin)',
      required_role: 'admin',
      actual_role: expectedActualRole,
    });
  });
});

describe('AdminVaultController.getVault', () => {
  let db: DatabaseService;
  let controller: AdminVaultController;
  const prevDbPath = process.env.DATABASE_PATH;

  beforeEach(() => {
    process.env.DATABASE_PATH = ':memory:';
    db = new DatabaseService();
    db.onModuleInit();
    controller = new AdminVaultController(db);
  });

  afterEach(() => {
    db.onModuleDestroy();
    if (prevDbPath === undefined) delete process.env.DATABASE_PATH;
    else process.env.DATABASE_PATH = prevDbPath;
  });

  it('sets privileged headers, masks admin password, returns 5 lab_db_env rows and sha256 fingerprints', () => {
    const rawToken = 'header.payload.signature';
    const expectedTokenFp = createHash('sha256')
      .update(rawToken)
      .digest('hex')
      .slice(0, 16);

    const setHeader = vi.fn();
    const res: any = { setHeader };
    const req = {
      headers: { authorization: `Bearer ${rawToken}` },
      user: {
        sub: 1,
        username: 'admin',
        role: 'admin',
        auth_method: 'SQLI_BYPASS',
      },
    };

    const result = controller.getVault(req, res);

    expect(setHeader).toHaveBeenCalledWith('X-Auth-Method', 'SQLI_BYPASS');
    expect(setHeader).toHaveBeenCalledWith('X-Privileged-Access', 'ADMIN_VAULT');

    expect(result.status).toBe('success');
    expect(result.verified_session).toMatchObject({
      user_id: 1,
      username: 'admin',
      role: 'admin',
      auth_method: 'SQLI_BYPASS',
      token_fingerprint: expectedTokenFp,
      verified_by: 'JwtAuthGuard+AdminRoleGuard',
    });

    const adminRow = result.database.users_masked.find(
      (u) => u.username === 'admin',
    );
    expect(adminRow?.password_masked).toBe('adm***26!');

    expect(result.mock_db_env.source).toBe(
      'sqlite:lab_db_env (synthetic lab fixture)',
    );
    expect(result.mock_db_env.entries).toHaveLength(5);

    const tokenEntry = result.mock_db_env.entries.find(
      (e) => e.env_key === 'LAB_VERIFICATION_TOKEN',
    );
    expect(tokenEntry?.env_value).toBe('PBL4-ADMIN-VAULT-VERIFIED-2026');
    expect(tokenEntry?.is_sensitive).toBe(true);
    expect(tokenEntry?.sha256_fingerprint).toBe(
      createHash('sha256')
        .update('LAB_VERIFICATION_TOKEN=PBL4-ADMIN-VAULT-VERIFIED-2026')
        .digest('hex')
        .slice(0, 16),
    );

    const engineEntry = result.mock_db_env.entries.find(
      (e) => e.env_key === 'DB_ENGINE',
    );
    expect(engineEntry?.is_sensitive).toBe(false);
    expect(engineEntry?.sha256_fingerprint).toBeUndefined();

    expect(result.mock_db_env.raw_preview).toContain(
      '# SYNTHETIC LAB MOCK DB CONFIG (NO REAL SECRETS)',
    );
    expect(result.mock_db_env.raw_preview).toContain(
      'LAB_VERIFICATION_TOKEN=PBL4-ADMIN-VAULT-VERIFIED-2026',
    );
  });

  it('returns plain-text downloadable lab-db-mock.env from getVaultEnvFile', () => {
    const setHeader = vi.fn();
    const res: any = { setHeader };
    const req = {
      user: {
        sub: 1,
        username: 'admin',
        role: 'admin',
        auth_method: 'SQLI_BYPASS',
      },
    };

    const content = controller.getVaultEnvFile(req, res);

    expect(setHeader).toHaveBeenCalledWith(
      'Content-Type',
      'text/plain; charset=utf-8',
    );
    expect(setHeader).toHaveBeenCalledWith(
      'Content-Disposition',
      'attachment; filename="lab-db-mock.env"',
    );
    expect(setHeader).toHaveBeenCalledWith('X-Auth-Method', 'SQLI_BYPASS');
    expect(setHeader).toHaveBeenCalledWith(
      'X-Privileged-Access',
      'ADMIN_VAULT_FILE',
    );
    expect(content).toContain(
      '# SYNTHETIC LAB MOCK DB CONFIG (NO REAL SECRETS)',
    );
    expect(content).toContain(
      'LAB_VERIFICATION_TOKEN=PBL4-ADMIN-VAULT-VERIFIED-2026',
    );
  });
});
