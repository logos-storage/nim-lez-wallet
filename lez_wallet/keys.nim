{.push raises: [].}

import pkg/nimcrypto/sha2
import pkg/secp256k1
import pkg/stew/byteutils
import pkg/stint

export secp256k1

type
  # The secret of a public account.
  # Each transaction contains a nonce, so the account secret is used to
  # produce a unique signing key for each transaction.
  PublicAccountSecret* = array[32, byte]
  # The address of an account on LEZ.
  AccountId* = array[32, byte]
  # A program can own many accounts, so the seed helps to identify a specific account.
  # hash(program id + seed) = account id
  PdaSeed* = array[32, byte]
  # Composed of 2 parts:
  #  - the key type (1 byte): the type of algorithm used for the signature.
  #  - the hash of the public key (32 bytes).
  #
  # LEZ keeps it in the account to check the next signature.
  SigningKeyState* = array[33, byte]

const
  # The key type of the Schnorr signature algorithm (BIP-340).
  # lee/state_machine/core/src/signing_key.rs KeyType::Schnorr
  SchnorrKeyType = 0'u8
  # Each LEZ hash starts with a domain: a fixed text, padded with zeros to 32 bytes.
  # The domain is used to differentiate the hashes, for example the account id of a
  # PDA and the account id of a public account.
  # Example: PDA account id = hash(domain + program id + seed)
  #
  # lee/state_machine/src/signature/signing_keys.rs DS_KEY_SEED
  DsKeySeed =
    "/LEE/v0.3/KeySeed/\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
  # lee/state_machine/src/signature/schnorr.rs DS_KEYGEN
  DsKeygen = "/LEE/v0.3/KeyGen/Schnorr/\x00\x00\x00\x00\x00\x00\x00"
  # lee/state_machine/src/signature/schnorr.rs DS_KEY
  DsKeyCommitment = "/LEE/v0.3/KeyCommitment/Schnorr/"
  # lee/state_machine/core/src/account.rs AccountId::for_initial_key
  PublicAccountIdPrefix = "/LEE/v0.3/AccountId/Public/\x00\x00\x00\x00\x00"
  # lee/state_machine/core/src/account.rs PREFIX_SCHNORR
  SchnorrAccountIdPrefix = "/LEE/v0.3/AccountId/Public/Schn/"
  # lee/state_machine/core/src/program/mod.rs AccountId::for_public_pda
  ProgramDerivedAccountIdPrefix =
    "/LEE/v0.2/AccountId/PDA/\x00\x00\x00\x00\x00\x00\x00\x00"

proc signingKey*(secret: PublicAccountSecret, nonce: uint64): SkSecretKey =
  ## Returns the key that signs the transaction with the given nonce.

  # lee/state_machine/src/signature/signing_keys.rs key_seed: the nonce is a u128.
  let seed = sha256.digest(
    DsKeySeed.toBytes & @secret & @[SchnorrKeyType] & @(nonce.u128.toBytesLE)
  ).data

  # lee/state_machine/src/signature/schnorr.rs keygen
  # The first attempt should be the right one, but we loop and retry
  # in case the key is not valid.
  for counter in 0 .. 255:
    let key = SkSecretKey.fromRaw(
      sha256.digest(DsKeygen.toBytes & @seed & @[counter.byte]).data
    )

    if key.isOk:
      return key.get()

  raiseAssert "one of the 256 candidates is a valid secp256k1 scalar"

proc keyState*(secret: PublicAccountSecret, nonce: uint64): SigningKeyState =
  ## Returns the signature algorithm and the hash of the public key that signs the
  ## transaction with the given nonce.

  let publicKey = signingKey(secret, nonce).toPublicKey().toXOnly()
  var state: SigningKeyState
  state[0] = SchnorrKeyType
  state[1 .. 32] = sha256.digest(DsKeyCommitment.toBytes & @(publicKey.toRaw)).data
  state

proc publicAccountId*(secret: PublicAccountSecret): AccountId =
  ## Returns the account id of the given secret.
  ## To generate the account id, we use the key of the first transaction
  ## to produce the same id for all the transactions.

  let
    initialKeyState = keyState(secret, 0)
    keyHash =
      sha256.digest(SchnorrAccountIdPrefix.toBytes & initialKeyState[1 .. 32]).data

  sha256.digest(PublicAccountIdPrefix.toBytes & @keyHash).data

proc publicPdaId*(programAccountId: AccountId, seed: PdaSeed): AccountId =
  ## Returns the account id of the PDA of the given program and seed.

  sha256.digest(ProgramDerivedAccountIdPrefix.toBytes & @programAccountId & @seed).data
