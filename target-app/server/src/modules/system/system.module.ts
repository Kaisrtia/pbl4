import { Module } from '@nestjs/common';
import { SystemController } from './system.controller';
import { ReportsModule } from '../reports/reports.module';

@Module({
  imports: [ReportsModule],
  controllers: [SystemController],
})
export class SystemModule {}
