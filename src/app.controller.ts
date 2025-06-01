import { Controller, Get } from '@nestjs/common';
import { AppService } from './app.service';

@Controller()
export class AppController {
  constructor(private readonly appService: AppService) {}

  @Get() // Or @Get('/status')
  getStatus(): {
    status: string;
    uptime: string;
    lastScheduledScan: string | null;
  } {
    return this.appService.getStatus();
  }
}
