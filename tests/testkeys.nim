import std/algorithm

import pkg/secp256k1
import pkg/stew/base58
import pkg/stew/byteutils
import pkg/unittest2

import lez_wallet/keys

# lez/testnet_initial_state/src/lib.rs PRIVATE_KEY_PUB_ACC_A
const PrivateKeyPubAccA: PublicAccountSecret = [
  16'u8, 162, 106, 154, 236, 125, 52, 184, 35, 100, 238, 174, 69, 197, 41, 77, 187, 10,
  118, 75, 0, 11, 148, 238, 185, 181, 133, 17, 220, 72, 124, 77,
]

func filled(value: byte): array[32, byte] =
  var bytes: array[32, byte]
  bytes.fill(value)
  bytes

suite "LEZ keys":
  test "signingKey computes the right value":
    # lee/state_machine/src/signature/signing_keys.rs signing_key_known_answers
    let
      secret = filled(7)
      nonce = 1'u64
      key = signingKey(secret, nonce).toPublicKey().toXOnly()

    check key.toHex() ==
      "c0ed4b72427094127108dc89df6134b26db2ff3646308e57e064de64d24db8aa"

  test "publicAccountId computes the right value":
    # lez/testnet_initial_state/src/lib.rs pub_state_consistency: PUB_ACC_A_TEXT_ADDR
    check Base58.encode(publicAccountId(PrivateKeyPubAccA)) ==
      "7VDm7YRPvimbZgCzuFqCGf6RwPsTV3XY5W9DzT71oain"
