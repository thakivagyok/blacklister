import { Test, TestingModule } from '@nestjs/testing';
import { RblService } from './rbl.service';

describe('RblService', () => {
  let service: RblService;

  beforeEach(async () => {
    const module: TestingModule = await Test.createTestingModule({
      providers: [RblService],
    }).compile();

    service = module.get<RblService>(RblService);
  });

  it('should be defined', () => {
    expect(service).toBeDefined();
  });
});
