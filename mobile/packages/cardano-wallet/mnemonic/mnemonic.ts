import {generateMnemonic, mnemonicToEntropy} from 'bip39'
import {walletRootKeyHexFromEntropy} from 'cml-mobile-bridge'
import {randomBytes} from 'react-native-randombytes'

const mnemonicStrengh = 160

export const generateAdaMnemonic = () =>
  generateMnemonic(mnemonicStrengh, randomBytes)

export const getMasterKeyFromMnemonic = (mnemonic: string) => {
  const entropyHex = mnemonicToEntropy(mnemonic)
  return Uint8Array.from(
    Buffer.from(walletRootKeyHexFromEntropy(entropyHex), 'hex'),
  )
}
