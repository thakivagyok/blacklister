import { Test, TestingModule } from '@nestjs/testing';
import { AppController } from './app.controller';
import { AppService } from './app.service';
import { ScanService } from './scheduler/scan.service'; // Added import
import { ConfigService } from '@nestjs/config'; // Added for ScanService mock

describe('AppController', () => {
  let appController: AppController;
  // let appService: AppService; // Removed unused variable

  // Mock ScanService
  const mockScanService = {
    getLastScheduledScanStartTime: jest.fn().mockReturnValue(new Date()),
  };

  beforeEach(async () => {
    const module: TestingModule = await Test.createTestingModule({
      controllers: [AppController],
      providers: [
        AppService,
        {
          provide: ScanService,
          useValue: mockScanService,
        },
        // Provide a mock for ConfigService if ScanService's constructor needs it,
        // even if it's not directly used by AppService in this test.
        // This is because AppService depends on ScanService, which depends on ConfigService.
        // For a unit test of AppController -> AppService, we mock ScanService directly.
        // If ScanService itself was being unit tested, ConfigService would be mocked there.
        // However, to instantiate AppService which needs ScanService, NestJS will try to resolve ScanService's dependencies.
        {
          provide: ConfigService,
          useValue: {
            get: jest.fn((key: string) => {
              if (key === 'app') return { scanCronPattern: '0 */4 * * *' };
              if (key === 'monitoredIps') return { targets: [] };
              return null;
            }),
          },
        },
      ],
    }).compile();

    appController = module.get<AppController>(AppController);
    // appService = module.get<AppService>(AppService); // Removed unused variable
  });

  describe('getStatus', () => {
    it('should return application status, uptime, last scan time, and version', () => {
      const result = appController.getStatus();
      expect(result).toHaveProperty('status', 'OK');
      expect(result).toHaveProperty('uptime');
      expect(typeof result.uptime).toBe('string');
      expect(result).toHaveProperty('lastScheduledScan');
      // Check if it's a valid ISO string or null
      if (result.lastScheduledScan !== null) {
        expect(new Date(result.lastScheduledScan).toISOString()).toBe(
          result.lastScheduledScan,
        );
      }
      expect(result).toHaveProperty('version');
      expect(typeof result.version).toBe('string');
    });

    it('should return null for lastScheduledScan if no scan has run', () => {
      mockScanService.getLastScheduledScanStartTime.mockReturnValueOnce(null);
      const result = appController.getStatus();
      expect(result.lastScheduledScan).toBeNull();
    });
  });
});
