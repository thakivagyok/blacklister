import {
  Controller,
  Get,
  Query,
  UseGuards,
  HttpException,
  HttpStatus,
  Logger,
  ValidationPipe,
  UseInterceptors, // For validating query parameters
} from '@nestjs/common';
import { ApiKeyAuthGuard } from './guards/api-key-auth.guard';
import { RblService, RblCheckResult } from '../rbl/services/rbl.service';

// Define a DTO for query parameter validation
import { IsIP } from 'class-validator';
import { CacheInterceptor } from '@nestjs/cache-manager';
class CheckIpQueryDto {
  @IsIP(4) // Validates for IPv4
  ip: string;
}

@Controller('api/v1') // Controller prefix
@UseGuards(ApiKeyAuthGuard) // Apply guard to all routes in this controller
@UseInterceptors(CacheInterceptor) // Apply cache interceptor
export class BlacklistController {
  private readonly logger = new Logger(BlacklistController.name);

  constructor(private readonly rblService: RblService) {}

  @Get('check') // Route will be /api/v1/check
  async checkIp(
    @Query(
      new ValidationPipe({ transform: true, expectedType: CheckIpQueryDto }),
    )
    query: CheckIpQueryDto,
  ): Promise<any> {
    const ipAddress = query.ip;
    this.logger.log(`JIT check request for IP: ${ipAddress}`);

    try {
      const rblResults: RblCheckResult[] =
        await this.rblService.checkIp(ipAddress);

      let overallStatus: 'listed' | 'not_listed' | 'partial_error' =
        'not_listed';
      const listedOnRbls: string[] = [];
      const errorsOnRbls: string[] = [];
      let atLeastOneSuccessfulCheck = false;

      rblResults.forEach((result) => {
        if (result.status === 'listed') {
          overallStatus = 'listed';
          listedOnRbls.push(result.rblDomain);
          atLeastOneSuccessfulCheck = true;
        } else if (result.status === 'not_listed') {
          atLeastOneSuccessfulCheck = true;
        } else {
          errorsOnRbls.push(result.rblDomain);
        }
      });

      // Refine overallStatus if it's not already 'listed'
      if (overallStatus === 'not_listed') {
        // Initially, or if all successful checks were 'not_listed'
        if (
          errorsOnRbls.length === rblResults.length &&
          rblResults.length > 0
        ) {
          // All checks resulted in some form of error
          this.logger.warn(
            `All RBL checks failed for IP ${ipAddress} during JIT check.`,
          );
          throw new HttpException(
            'All RBL checks failed, unable to determine status.',
            HttpStatus.SERVICE_UNAVAILABLE,
          );
        } else if (errorsOnRbls.length > 0 && atLeastOneSuccessfulCheck) {
          // Some errors, but also some successful 'not_listed' checks
          overallStatus = 'partial_error';
        }
        // If it remains 'not_listed' here, it means all successful checks were 'not_listed' and no errors occurred,
        // or errors occurred but didn't meet the criteria for 'partial_error'.
      }
      // If overallStatus was 'listed' from the loop, it remains 'listed'.

      return {
        queriedIp: ipAddress,
        checkTimestamp: new Date().toISOString(),
        overallStatus: overallStatus,
        rblResults: rblResults,
        summary: {
          totalRblsChecked: rblResults.length,
          rblsListedOn: listedOnRbls,
          rblsWithError: errorsOnRbls,
        },
      };
    } catch (error: unknown) {
      this.logger.error(
        `Error during JIT check for IP ${ipAddress}: ${(error as Error)?.message}`,
        (error as Error)?.stack,
      );
      if (error instanceof HttpException) {
        throw error; // Re-throw if it's already an HttpException
      }
      throw new HttpException(
        'An unexpected error occurred while checking the IP address.',
        HttpStatus.INTERNAL_SERVER_ERROR,
      );
    }
  }
}
