import { Controller, Get } from '@nestjs/common';
import { ApiTags, ApiOperation, ApiResponse } from '@nestjs/swagger';
import { AppService } from './app.service';
import { AppStatusResponseDto } from './app-status-response.dto';

@ApiTags('Application Health')
@Controller()
export class AppController {
  constructor(private readonly appService: AppService) {}

  @Get() // Or @Get('/status')
  @ApiOperation({
    summary: 'Get application status and health information.',
    description:
      'Provides the current operational status, uptime, and the timestamp of the last scheduled RBL scan.',
  })
  @ApiResponse({
    status: 200,
    description: 'Application status information retrieved successfully.',
    type: AppStatusResponseDto,
  })
  getStatus(): AppStatusResponseDto {
    return this.appService.getStatus();
  }
}
