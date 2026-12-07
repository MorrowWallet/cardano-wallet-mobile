import {Chain} from '@yoroi/types'

import {API_ENDPOINTS} from '../api/config'
import {getBackendZeroUrl} from './url-mapping'

describe('getBackendZeroUrl', () => {
  it('maps the Morrow Wallet mainnet API to the mainnet backend-zero endpoint', () => {
    expect(getBackendZeroUrl('https://api.morrowwallet.com/api')).toBe(
      API_ENDPOINTS[Chain.Network.Mainnet].root,
    )
  })

  it('maps the Morrow Wallet preprod API to the preprod backend-zero endpoint', () => {
    expect(getBackendZeroUrl('https://api-preprod.morrowwallet.com/api')).toBe(
      API_ENDPOINTS[Chain.Network.Preprod].root,
    )
  })

  it('keeps the legacy preprod API mapped to preprod for existing wallets', () => {
    expect(
      getBackendZeroUrl('https://preprod-backend.yoroiwallet.com/api'),
    ).toBe(API_ENDPOINTS[Chain.Network.Preprod].root)
  })

  it('does not classify unrelated hosts by a matching URL substring', () => {
    expect(
      getBackendZeroUrl('https://api-preprod.morrowwallet.com.example.org/api'),
    ).toBe(API_ENDPOINTS[Chain.Network.Mainnet].root)
  })
})
