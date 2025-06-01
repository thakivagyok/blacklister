import { Injectable, OnModuleInit, OnModuleDestroy } from '@nestjs/common';
import { PrismaClient } from '@prisma/client';

@Injectable()
export class PrismaService
  extends PrismaClient
  implements OnModuleInit, OnModuleDestroy
{
  constructor() {
    super({
      // You can pass PrismaClient options here, for example:
      // log: ['query', 'info', 'warn', 'error'], // To see Prisma query logs
    });
  }

  async onModuleInit() {
    // Note: it's important to connect before any queries are issued,
    // although Prisma Client often handles this lazily.
    // Explicitly connecting can help catch configuration issues early.
    await this.$connect();
  }

  async onModuleDestroy() {
    // Gracefully disconnect when the application shuts down
    await this.$disconnect();
  }

  // Optional: If you need to handle specific shutdown signals for Prisma
  // (more common in standalone scripts than typical NestJS apps which handle shutdown)
  // async enableShutdownHooks(app: INestApplication) {
  //   process.on('beforeExit', async () => {
  //     await app.close();
  //   });
  // }
}
