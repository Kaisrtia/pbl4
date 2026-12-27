import {
  Injectable,
  BadRequestException,
  NotFoundException,
  Inject,
  Logger,
} from '@nestjs/common';
import path from 'path';
import fs from 'fs';
import {
  DEFENSE_SERVICE_TOKEN,
  IDefenseService,
} from '../defense/defense.constants';
import { envConfig } from '../../config/env.config';

@Injectable()
export class FilesService {
  private readonly logger = new Logger(FilesService.name);
  private readonly publicDir = path.resolve(
    process.cwd(),
    envConfig.publicFilesDir,
  );

  constructor(
    @Inject(DEFENSE_SERVICE_TOKEN)
    private readonly defenseService: IDefenseService,
  ) {
    // Đảm bảo thư mục public file tồn tại và có file mẫu
    if (!fs.existsSync(this.publicDir)) {
      fs.mkdirSync(this.publicDir, { recursive: true });
      fs.writeFileSync(
        path.join(this.publicDir, 'sample_report.txt'),
        'PBL4 DevSec Shop - Sample Public Document Content\nGenerated for testing purposes.',
      );
    }
  }

  resolveFilePath(filename: string): {
    fullPath: string;
    isTraversalDetected: boolean;
  } {
    const hasTraversalPattern =
      filename.includes('..') ||
      filename.includes('/') ||
      filename.includes('\\');

    if (hasTraversalPattern) {
      throw new BadRequestException({
        statusCode: 400,
        error: 'Bad Request',
        message: 'Tên file không hợp lệ!',
      });
    }

    const targetPath = path.resolve(this.publicDir, filename);
    if (!fs.existsSync(targetPath)) {
      throw new NotFoundException(`Không tìm thấy file: ${filename}`);
    }

    return {
      fullPath: targetPath,
      isTraversalDetected: false,
    };
  }
}
