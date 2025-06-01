import {
  RblProfile,
  RblListingIndicator,
  defaultErrorHandling,
  defaultNonListingIndicators,
} from '../../rbl-profiles.config';

const profile: Omit<RblProfile, 'rblDomain'> = {
  queryRecordType: 'A',
  listingIndicators: [
    {
      recordType: 'A',
      valuePattern: '^127\\.0\\.0\\..*',
      signifies: 'listed',
    },
    // Spamhaus ZEN often returns specific codes like 127.0.0.2 (SBL), .4 (XBL), .10/.11 (PBL)
    // The generic pattern covers these. More specific indicators could be added if needed.
  ] as RblListingIndicator[], // Added type assertion here
  nonListingIndicators: defaultNonListingIndicators,
  fetchTxtRecordOnAListing: true,
  txtRecordInterpretation: { providesReason: true },
  errorHandling: defaultErrorHandling,
};

export default profile;
