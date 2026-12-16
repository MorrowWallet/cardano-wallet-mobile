# CML native module

This directory contains the app-private React Native module that exposes
Cardano Multiplatform Library (CML) operations to the mobile app. It is built
as part of `cardano-wallet-mobile`; it is not a separately published or
installed library.

The TypeScript entry point is `src/cml.ts`. Native implementations live in
`cpp/`, `ios/`, `android/`, and `rust/`. The module does not expose CSL class
objects.

## Local development

Install dependencies from `mobile/` with `npm ci`, then run the app's normal
tests and platform builds. Rust targets and the platform toolchains are
required for native builds. The npm package link is local:

```json
"cml-mobile-bridge": "file:./native/cml"
```

Do not publish this package independently. Changes to its APIs and native
implementations should be reviewed with their mobile-app call sites.
