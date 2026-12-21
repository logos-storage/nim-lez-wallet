version = "0.1.0"
author = "Logos Storage Team"
description = "Minimal LEZ wallet: one public account, public transactions"
license = "MIT"

# Same versions as logos-storage-nim, which imports this package.
requires "nim >= 2.2.14 & < 2.3.0"
requires "chronos#2d81a7625d74269581ba24c8bc40b69fccf27d47"
requires "secp256k1 >= 0.7.0.8.0 & < 0.8.0"
requires "nimcrypto >= 0.7.3 & < 0.8.0"
requires "results >= 0.5.0 & < 0.6.0"
requires "stew >= 0.4.2 & < 0.6.0"
requires "stint >= 0.8.2 & < 0.9.0"
requires "unittest2 >= 0.2.5 & < 0.3.0"

task testIntegration, "Run the tests with a local LEZ sequencer (needs podman-compose)":
  exec "nimble c -r tests/integration/testsequencer.nim"

task format, "Format the code with nph":
  exec "nph lez_wallet tests lez_wallet.nimble"
