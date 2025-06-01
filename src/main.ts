import { NestFactory } from '@nestjs/core';
import { AppModule } from './app.module';
import { ValidationPipe, Logger } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import helmet from 'helmet';

async function bootstrap() {
  const app = await NestFactory.create(AppModule);

  // Check for API_KEY
  const configService = app.get(ConfigService);
  const apiKey = configService.get<string>('app.apiKey');

  if (!apiKey) {
    Logger.error(
      'FATAL ERROR: API_KEY environment variable is not set.',
      'Bootstrap',
    );
    process.exit(1);
  }

  app.use(
    helmet({
      contentSecurityPolicy: false,
    }),
  );
  app.useGlobalPipes(
    new ValidationPipe({
      whitelist: true, // Strip properties that do not have any decorators
      forbidNonWhitelisted: true, // Throw an error if non-whitelisted values are provided
      transform: true, // Automatically transform payloads to DTO instances
      transformOptions: {
        enableImplicitConversion: true, // Allow conversion of basic types
      },
    }),
  );
  await app.listen(process.env.PORT ?? 3000);
}
void bootstrap();
