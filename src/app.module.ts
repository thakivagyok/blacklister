import { CacheInterceptor, CacheModule } from '@nestjs/cache-manager';
import { ExecutionContext, Module } from '@nestjs/common';
import { ConfigModule, ConfigService } from '@nestjs/config';
import { ThrottlerGuard, ThrottlerModule } from '@nestjs/throttler';
import { Request } from 'express';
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
import appConfig, { AppConfig } from './config/app.config';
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
    ThrottlerModule.forRootAsync({
      // imports: [ConfigModule], // Removed this to rely purely on global ConfigModule
      inject: [ConfigService],
      useFactory: (configService: ConfigService) => {
        const appConfigObj = configService.get<AppConfig>('app');

        // Directly use the value from the appConfigObj if available, otherwise try direct get with default
        const effectiveWhitelistedIps =
          appConfigObj?.throttlerWhitelistedIps ||
          configService.get<string[]>('app.throttlerWhitelistedIps', []);

        // Optional: Log once during setup if needed for future, but keeping it clean for now.
        // if (effectiveWhitelistedIps.length > 0) {
        //   const setupLogger = new Logger('ThrottlerSetup');
        //   setupLogger.log(`Throttler whitelisted IPs: [${effectiveWhitelistedIps.join(', ')}]`);
        // }

        return [
          {
            ttl: 60000, // Default TTL from previous static config
            limit: 10, // Default limit from previous static config
            skipIf: (context: ExecutionContext) => {
              const req: Request = context.switchToHttp().getRequest();
              const clientIp = req.ip;
              if (clientIp && effectiveWhitelistedIps.length > 0) {
                return effectiveWhitelistedIps.includes(clientIp);
              }
              return false;
            },
          },
        ];
      },
    }),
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
