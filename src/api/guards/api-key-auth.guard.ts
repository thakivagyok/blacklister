import {
  CanActivate,
  ExecutionContext,
  Injectable,
  UnauthorizedException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { Observable } from 'rxjs';
import { AppConfig } from '../../config/app.config'; // To get apiKey type if needed

@Injectable()
export class ApiKeyAuthGuard implements CanActivate {
  private readonly expectedApiKey: string;

  constructor(private readonly configService: ConfigService) {
    // It's better to fetch the API key once in the constructor
    // Assuming 'app.apiKey' is the path in your AppConfig
    const appCfg = this.configService.get<AppConfig>('app');
    if (!appCfg || !appCfg.apiKey) {
      // This case should ideally be handled by a startup check or a default secure key
      throw new Error('API Key not configured in application settings.');
    }
    this.expectedApiKey = appCfg.apiKey;
  }

  canActivate(
    context: ExecutionContext,
  ): boolean | Promise<boolean> | Observable<boolean> {
    const request = context.switchToHttp().getRequest<Request>();
    const submittedApiKey = request.headers?.['x-api-key'] as
      | string
      | undefined; // Case-insensitive by default for headers

    if (!submittedApiKey) {
      throw new UnauthorizedException('API key is missing.');
    }

    if (submittedApiKey === this.expectedApiKey) {
      return true;
    } else {
      throw new UnauthorizedException('Invalid API key.');
    }
  }
}
