import { Module } from '@nestjs/common';
import { BlacklistController } from './blacklist.controller';
import { RblModule } from '../rbl/rbl.module'; // Import RblModule
import { CacheModule } from '@nestjs/cache-manager';

@Module({
  imports: [RblModule, CacheModule.register()], // Add RblModule here
  controllers: [BlacklistController],
})
export class ApiModule {}
