import { Module } from '@nestjs/common';
import { RblService } from './services/rbl.service';

@Module({
  providers: [RblService],
  exports: [RblService], // Export RblService
})
export class RblModule {}
