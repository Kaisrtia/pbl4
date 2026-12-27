import {
  Injectable,
  CanActivate,
  ExecutionContext,
  ForbiddenException,
} from '@nestjs/common';

@Injectable()
export class AdminRoleGuard implements CanActivate {
  canActivate(context: ExecutionContext): boolean {
    const request = context.switchToHttp().getRequest();
    const user = request?.user;

    if (user?.role === 'admin') {
      return true;
    }

    throw new ForbiddenException({
      statusCode: 403,
      error: 'Forbidden',
      message:
        'Truy cập bị từ chối: Yêu cầu quyền quản trị viên (role=admin)',
      required_role: 'admin',
      actual_role: user?.role ?? 'anonymous',
    });
  }
}
