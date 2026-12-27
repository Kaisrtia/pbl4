import { Module } from '@nestjs/common';
import { APP_GUARD, APP_INTERCEPTOR } from '@nestjs/core';
import { DatabaseModule } from './database/database.module';
import { DefenseModule } from './modules/defense/defense.module';
import { AuthModule } from './modules/auth/auth.module';
import { ReportsModule } from './modules/reports/reports.module';
import { FilesModule } from './modules/files/files.module';
import { SystemModule } from './modules/system/system.module';
import { ProductsModule } from './modules/products/products.module';
import { CartModule } from './modules/cart/cart.module';
import { DocumentsModule } from './modules/documents/documents.module';
import { TelemetryInterceptor } from './common/interceptors/telemetry.interceptor';
import { DataPlaneOverloadInterceptor } from './common/interceptors/data-plane-overload.interceptor';
import { L7IpBlockGuard } from './modules/defense/guards/l7-ip-block.guard';
import { AppController } from './app.controller';
import { AppService } from './app.service';

@Module({
  imports: [
    DatabaseModule,
    DefenseModule,
    AuthModule,
    ReportsModule,
    FilesModule,
    SystemModule,
    ProductsModule,
    CartModule,
    DocumentsModule,
  ],
  controllers: [AppController],
  providers: [
    AppService,
    {
      provide: APP_GUARD,
      useClass: L7IpBlockGuard,
    },
    {
      provide: APP_INTERCEPTOR,
      useClass: TelemetryInterceptor,
    },
    {
      provide: APP_INTERCEPTOR,
      useClass: DataPlaneOverloadInterceptor,
    },
  ],
})
export class AppModule {}
