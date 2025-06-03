import { NestFactory } from '@nestjs/core';
import { NestExpressApplication } from '@nestjs/platform-express'; // Import NestExpressApplication
import { AppModule } from './app.module';
import { ValidationPipe, Logger } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import helmet from 'helmet';
import { DocumentBuilder, SwaggerModule } from '@nestjs/swagger'; // Added imports

async function bootstrap() {
  const app = await NestFactory.create<NestExpressApplication>(AppModule); // Specify NestExpressApplication
  app.set('trust proxy', 1); // Trust first hop for X-Forwarded-For

  // Swagger (OpenAPI) Setup
  const swaggerConfig = new DocumentBuilder()
    .setTitle('Blacklister API')
    .setDescription(
      'API for checking IP addresses against Real-time Blackhole Lists (RBLs).',
    )
    .setVersion('1.0')
    .addTag('Blacklist', 'Operations related to IP blacklist checking')
    .addApiKey(
      { type: 'apiKey', name: 'X-API-KEY', in: 'header' },
      'ApiKeyAuth',
    ) // For documenting the API key
    .build();
  const document = SwaggerModule.createDocument(app, swaggerConfig);
  SwaggerModule.setup('api/v1/docs', app, document, {
    jsonDocumentUrl: '/api/v1/docs/json',
  });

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
