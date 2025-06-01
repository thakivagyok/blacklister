import { Module } from '@nestjs/common';
import { ScanService } from './scan.service';
import { RblModule } from '../rbl/rbl.module';
import { PrismaModule } from '../prisma/prisma.module';

@Module({
  imports: [RblModule, PrismaModule], // Import RblModule and PrismaModule
  providers: [ScanService],
  exports: [ScanService], // Added ScanService to exports
})
export class SchedulerModule {}
