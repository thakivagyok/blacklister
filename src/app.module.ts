import { CacheInterceptor, CacheModule } from '@nestjs/cache-manager';
import { Module } from '@nestjs/common';
import { ConfigModule } from '@nestjs/config';
import { ThrottlerGuard, ThrottlerModule } from '@nestjs/throttler';
import { AppController } from './app.controller';
import { AppService } from './app.service';
import { RblModule } from './rbl/rbl.module';
import { PrismaModule } from './prisma/prisma.module';
import { SchedulerModule } from './scheduler/scheduler.module';
import { ScheduleModule } from '@nestjs/schedule';
import { EventEmitterModule } from '@nestjs/event-emitter';
import { NotificationModule } from './notification/notification.module';
import { ApiModule } from './api/api.module';
import { APP_GUARD, APP_INTERCEPTOR } from '@nestjs/core';
import { ApiKeyAuthGuard } from './api/guards/api-key-auth.guard';
import appConfig from './config/app.config';
import rblProfilesConfig from './config/rbl-profiles.config';
import monitoredIpsConfig from './config/monitored-ips.config';
import notifmeConfig from './config/notifme.config';

@Module({
  imports: [
    CacheModule.register({
      isGlobal: true, // Makes CacheModule available globally
      ttl: 600000, // Cache TTL in milliseconds (10 minutes)
    }),
    ConfigModule.forRoot({
      isGlobal: true, // Makes ConfigService available throughout the app
      load: [appConfig, rblProfilesConfig, monitoredIpsConfig, notifmeConfig],
    }),
    ThrottlerModule.forRoot([
      {
        ttl: 60000, // milliseconds
        limit: 10,
      },
    ]),
    RblModule,
    PrismaModule,
    SchedulerModule,
    ScheduleModule.forRoot(), // Initialize scheduling
    EventEmitterModule.forRoot(),
    NotificationModule,
    ApiModule, // Initialize event emitter
  ],
  controllers: [AppController],
  providers: [
    {
      provide: APP_INTERCEPTOR,
      useClass: CacheInterceptor,
    },
    AppService,
    {
      provide: APP_GUARD,
      useClass: ApiKeyAuthGuard,
    },
    {
      provide: APP_GUARD,
      useClass: ThrottlerGuard,
    },
  ],
})
export class AppModule {}
