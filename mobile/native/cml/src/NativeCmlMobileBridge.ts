import type {TurboModule} from 'react-native';
import {TurboModuleRegistry} from 'react-native';

export interface Spec extends TurboModule {
  install(): Object;
}

export default TurboModuleRegistry.getEnforcing<Spec>('CmlMobileBridge');
