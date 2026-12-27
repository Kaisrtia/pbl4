import { Module } from '@nestjs/common';
import { JwtModule } from '@nestjs/jwt';
import { AuthController } from './auth.controller';
import { AdminVaultController } from './admin-vault.controller';
import { AuthService } from './auth.service';
import { JwtAuthGuard } from './guards/jwt-auth.guard';
import { AdminRoleGuard } from './guards/admin-role.guard';
import { envConfig } from '../../config/env.config';

@Module({
  imports: [
    JwtModule.register({
      secret: envConfig.jwtSecret,
      signOptions: {
        expiresIn: envConfig.jwtExpiresIn as any,
      },
    }),
  ],
  controllers: [AuthController, AdminVaultController],
  providers: [AuthService, JwtAuthGuard, AdminRoleGuard],
  exports: [AuthService, JwtModule, JwtAuthGuard, AdminRoleGuard],
})
export class AuthModule {}
