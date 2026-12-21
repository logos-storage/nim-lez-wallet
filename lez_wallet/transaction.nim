{.push raises: [].}

import std/algorithm

import pkg/nimcrypto/sha2
import pkg/nimcrypto/sysrand
import pkg/secp256k1
import pkg/stew/byteutils
import pkg/stew/endians2
import pkg/stint

import ./keys

export keys, stint

type
  Authority* {.pure.} = enum
    ## Define the authorisation type for the transaction signature.
    None = 0
    Signer = 1

  Actor* = object ## An actor is an account for a specific program.
    accountId*: AccountId
    programAccountId*: AccountId

  PdaEvidence* = object ## Proves that an account is the PDA of this program and seed.
    program*: AccountId
    seed*: PdaSeed

  # The id of the zone where the transaction runs.
  ZoneId* = array[32, byte]

  # The content of a public transaction.
  Message* = object
    # The actors that the transaction uses, each one only once.
    # The actor of `to` must be in this list too. If not, LEZ drops the transaction.
    actors*: seq[(Actor, Authority)]
    to*: Actor
    messageData*: seq[byte]
    signer*: AccountId
    nonce*: uint64
    pdaEvidence*: PdaEvidence

    # The maximum quantity of gas that the transaction can use.
    # If the transaction fails, LEZ can charge all of it, even the gas not used.
    gasLimit*: uint64

    # The maximum amount that the payer accepts to pay, for the gas and for the size
    # of the transaction.
    maxFee*: UInt128

const
  # The account doesn't sign the message itself, it signs a hash.
  # This hash is computed in 2 steps, and each step has its own domain:
  #  1. message hash = hash(MessagePrefix + message)
  #  2. hash to sign = hash(KeyedMessagePrefix + zone id + message hash + next key hash)
  # lee/state_machine/src/public_transaction/message.rs PREFIX
  MessagePrefix = "/LEE/v0.3/Message/Public/\x00\x00\x00\x00\x00\x00\x00".toBytes
  # lee/state_machine/src/public_transaction/message.rs KEYED_PREFIX
  KeyedMessagePrefix = "/LEE/v0.4/KeyedMessage/Public/\x00\x00".toBytes

  # The first byte of a transaction is its type: public or private.
  # lez/common/src/transaction.rs LeeTransaction::Public
  PublicTransactionTag = 0'u8

  # The first byte of an evidence is its type: a key or a PDA.
  # lee/state_machine/src/transaction_message.rs PublicAccountEvidence::Pda
  PdaEvidenceTag = 1'u8

  # The fee of a transaction has 2 prices, and both can change at each block:
  #  - the execution base fee: the price of one unit of gas.
  #  - the storage base fee: the price of one byte of the transaction.
  #
  # LEZ refuses a transaction when its fee is higher than its max fee. The prices can
  # rise while the transaction waits, so the max fee is computed with the highest
  # prices possible after 5 blocks.
  # Example: a price of 64 can rise to 114 after 5 blocks.
  # lez/wallet/src/config.rs default_fee_headroom_blocks
  FeeHeadroomBlocks = 5

func u32LE(length: int): array[4, byte] =
  ## Returns the number of elements of a list, on 4 bytes.
  ## In borsh, the binary format of LEZ, a list starts with its number of elements.
  ## Example: the list of bytes [7, 9] becomes 02 00 00 00 07 09.
  length.uint32.toBytesLE

func encode(message: Message): seq[byte] =
  ## Encodes the message in borsh.
  ## The fields are written one after the other, without their names.
  ## The accounts are sorted, because LEZ refuses a list that is not sorted.
  let actors =
    message.actors.sortedByIt(it[0].accountId.toHex & it[0].programAccountId.toHex)

  # Get the number of actors
  var bytes = @(u32LE(actors.len))

  # Write each actor with the authority type
  for (actor, authority) in actors:
    bytes.add(actor.accountId)
    bytes.add(actor.programAccountId)
    bytes.add(ord(authority).byte)

  # The list of the accounts that sign the transaction.
  # This lib supports only one account.
  bytes.add(u32LE(1))
  bytes.add(message.signer)

  # Add two empty lists used only for private transactions, NOT SUPPORTED currently
  # by this lib.
  bytes.add(u32LE(0))
  bytes.add(u32LE(0))

  # Add the program to run and the account it runs on.
  # Example: for a transfer, the token program and the account of the sender.
  bytes.add(message.to.accountId)
  bytes.add(message.to.programAccountId)

  # Add the message data
  bytes.add(u32LE(message.messageData.len))
  bytes.add(message.messageData)

  # The list of the nonces: the account that signs, with its nonce on 16 bytes.
  # Since we support one account signature, we have only one nonce.
  bytes.add(u32LE(1))
  bytes.add(message.signer)
  bytes.add(message.nonce.u128.toBytesLE)

  # The fee is optional: the first byte is 1 when there is a fee, 0 when there is none.
  bytes.add(1'u8)

  bytes.add(message.signer)
  bytes.add(message.gasLimit.toBytesLE)

  # We don't support tip.
  bytes.add(0'u64.toBytesLE)

  bytes.add(message.maxFee.toBytesLE)

  # LEZ expects a list of evidences, and each one is a key or a PDA.
  # This lib supports only one PDA.
  # Example: the first registration of a name creates a new PDA.
  bytes.add(u32LE(1))

  bytes.add(PdaEvidenceTag)
  bytes.add(message.pdaEvidence.program)
  bytes.add(message.pdaEvidence.seed)

  bytes

func hashToSign(
    messageBytes: seq[byte], zone: ZoneId, nextKeyState: SigningKeyState
): array[32, byte] =
  ## Returns the hash that the account signs.
  ## Each transaction hash is signed and contains the hash of the next public key.
  ## For example, transaction 5 contains the hash of the public key of transaction 6.
  ##
  ## If an attacker tries to sign transaction 6 with their own key, LEZ refuses the
  ## transaction, because it can check the public key with the hash from transaction 5.

  # lee/state_machine/src/transaction_message.rs message_with_keys and hash_with_keys
  let messageHash = sha256.digest(MessagePrefix & messageBytes).data
  sha256.digest(KeyedMessagePrefix & @zone & @messageHash & @nextKeyState).data

proc signTransaction*(
    message: Message, secret: PublicAccountSecret, zone: ZoneId
): seq[byte] =
  ## Returns the signed transaction.

  let
    messageBytes = encode(message)
    signingKey = signingKey(secret, message.nonce)
    nextKeyState = keyState(secret, message.nonce + 1)

  var auxRand: array[32, byte]

  if randomBytes(auxRand) != auxRand.len:
    raiseAssert "the OS gives no random bytes to sign"

  let signature = signingKey.signSchnorr(
    hashToSign(messageBytes, zone, nextKeyState), Opt.some(auxRand)
  )

  # lee/state_machine/src/signature/signing_keys.rs Signer::auth_data
  # LEZ knows the hash of the public key from the previous transaction, except for
  # the first transaction: it doesn't have a previous one, so we add the hash of its public key.
  var authData: seq[byte]

  if message.nonce == 0:
    authData.add(keyState(secret, 0))

  authData.add(signature.toRaw)
  authData.add(signingKey.toPublicKey().toXOnly().toRaw)

  # Start with the type of the transaction
  var bytes = @[PublicTransactionTag]

  # Add the message
  bytes.add(messageBytes)

  # The list of the signatures.
  # This lib supports only one.
  bytes.add(u32LE(1))

  # Add the signature and the public key
  bytes.add(u32LE(authData.len))
  bytes.add(authData)

  # Add the hash of the next public key
  bytes.add(nextKeyState)

  bytes

func baseFeeCeiling(baseFee: uint64): UInt128 =
  ## Returns the highest base fee possible after FeeHeadroomBlocks blocks.
  ## At each block, the base fee can rise by 1/8, at least by 1.

  # lez/wallet/src/lib.rs base_fee_ceilings
  # lez/programs/fee/core/src/market.rs next_base_fee
  var fee = baseFee.u128

  for _ in 1 .. FeeHeadroomBlocks:
    fee = fee + max(1.u128, fee div 8.u128)

  fee

func maxFee*(baseFeeExecution, baseFeeStorage, gasLimit, wireBytes: uint64): UInt128 =
  ## Returns the highest fee that the payer accepts for the transaction. wireBytes is
  ## the size of the signed transaction.

  # lez/programs/fee/core/src/assess.rs fee_for, with no tip
  gasLimit.u128 * baseFeeCeiling(baseFeeExecution) +
    wireBytes.u128 * baseFeeCeiling(baseFeeStorage)

func transactionSize*(message: Message): uint64 =
  ## Returns the size of the signed transaction, without signing it.
  ## LEZ has a price per byte, so we need the size to compute the max fee.

  # lez/wallet/src/lib.rs signed_wire_bytes
  # signTransaction adds these bytes to the message:
  #  - the type of the transaction (1)
  #  - the number of signatures (4) and the size of the next part (4)
  #  - the signature (64) and the public key (32)
  #  - the hash of the next public key, with its key type (33)
  var size = encode(message).len + 1 + 4 + 4 + 64 + 32 + 33

  # The first transaction also contains the hash of its own public key.
  if message.nonce == 0:
    size += 33

  size.uint64
