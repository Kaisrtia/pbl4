import {
  BadRequestException,
  Injectable,
  UnauthorizedException,
  Inject,
  Logger,
} from '@nestjs/common';
import { JwtService } from '@nestjs/jwt';
import { LoginDto } from './dto/login.dto';
import { DatabaseService } from '../../database/database.service';
import {
  DEFENSE_SERVICE_TOKEN,
  IDefenseService,
} from '../defense/defense.constants';
import { envConfig } from '../../config/env.config';

@Injectable()
export class AuthService {
  private readonly logger = new Logger(AuthService.name);

  constructor(
    private readonly db: DatabaseService,
    private readonly jwtService: JwtService,
    @Inject(DEFENSE_SERVICE_TOKEN)
    private readonly defenseService: IDefenseService,
  ) {}

  async login(dto: LoginDto) {
    if (
      !dto ||
      typeof dto.username !== 'string' ||
      typeof dto.password !== 'string' ||
      dto.username.length === 0
    ) {
      throw new BadRequestException(
        'Vui lòng cung cấp username và password hợp lệ dạng chuỗi',
      );
    }

    const users: any[] = this.db.query(
      'SELECT id, username, role, full_name, email FROM users WHERE username = ? AND password = ?',
      [dto.username, dto.password],
    );

    if (!users || users.length === 0) {
      throw new UnauthorizedException(
        'Tài khoản hoặc mật khẩu không chính xác',
      );
    }

    const user = users[0];

    const jwtPayload = {
      sub: user.id,
      username: user.username,
      role: user.role,
      fullName: user.full_name,
      email: user.email,
    };

    const accessToken = this.jwtService.sign(jwtPayload);

    return {
      status: 'success',
      message: 'Đăng nhập thành công',
      user: {
        id: user.id,
        username: user.username,
        role: user.role,
        fullName: user.full_name,
        email: user.email,
      },
      defense_mode: 'SECURED_PREPARED_QUERY',
      token_type: 'Bearer',
      access_token: accessToken,
      token: accessToken,
      expires_in: envConfig.jwtExpiresIn,
    };
  }
}
