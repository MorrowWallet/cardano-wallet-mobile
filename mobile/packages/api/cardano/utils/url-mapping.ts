import {Chain} from '@yoroi/types'

import {API_ENDPOINTS} from '../api/config'

/**
 * Get backend-zero base URL from legacy API URL
 */
export const getBackendZeroUrl = (legacyApiUrl: string): string => {
  let hostname: string
  try {
    hostname = new URL(legacyApiUrl).hostname
  } catch {
    return API_ENDPOINTS[Chain.Network.Mainnet].root
  }

  if (
    hostname === 'api-preprod.morrowwallet.com' ||
    hostname === 'preprod-backend.yoroiwallet.com'
  ) {
    return API_ENDPOINTS[Chain.Network.Preprod].root
  }

  // Default to mainnet if can't determine
  return API_ENDPOINTS[Chain.Network.Mainnet].root
}
