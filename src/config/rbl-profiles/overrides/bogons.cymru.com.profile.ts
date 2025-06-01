import {
  RblProfile,
  defaultErrorHandling,
  defaultListingIndicators,
  defaultNonListingIndicators,
} from '../../rbl-profiles.config';

const profile: Omit<RblProfile, 'rblDomain'> = {
  queryRecordType: 'A',
  listingIndicators: defaultListingIndicators,
  nonListingIndicators: defaultNonListingIndicators,
  fetchTxtRecordOnAListing: true,
  txtRecordInterpretation: { providesReason: true },
  errorHandling: defaultErrorHandling,
};

export default profile;
