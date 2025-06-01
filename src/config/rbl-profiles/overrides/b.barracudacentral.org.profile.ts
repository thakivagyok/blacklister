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
  fetchTxtRecordOnAListing: false,
  txtRecordInterpretation: { providesReason: false },
  errorHandling: defaultErrorHandling,
};

export default profile;
