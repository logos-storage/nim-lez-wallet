{.push raises: [].}

import std/algorithm
import std/options

import pkg/nimcrypto/sha2
import pkg/nimcrypto/sysrand
import pkg/secp256k1
import pkg/stew/byteutils
import pkg/stew/endians2
import pkg/stint

import ./keys

export keys, options, stint

type
  # Whether the signature of the transaction authorizes an actor.
  Authority* {.pure.} = enum
    None = 0
    Signer = 1

  # An account under one program. Each program keeps its own state in the account.
  Actor* = object
    accountId*: AccountId
    programAccountId*: AccountId

  # The fee that the payer accepts for the transaction.
  FeeDeclaration* = object
    payer*: AccountId
    gasLimit*: uint64
    tip*: uint64
    maxFee*: UInt128

  # Proves that an account is the PDA of this program and seed.
  PdaEvidence* = object
    program*: AccountId
    seed*: PdaSeed

  # The id of the zone (the chain) where the transaction runs.
  ZoneId* = array[32, byte]

  # The content of a public transaction, without the signature.
  Message* = object
    actors*: seq[(Actor, Authority)]
    to*: Actor
    messageData*: seq[byte]
    nonces*: seq[(AccountId, uint64)]
    fee*: Option[FeeDeclaration]
    admissionEvidence*: seq[PdaEvidence]

const
  # lee/state_machine/src/public_transaction/message.rs PREFIX
  MessagePrefix = "/LEE/v0.3/Message/Public/\x00\x00\x00\x00\x00\x00\x00"
  # lee/state_machine/src/public_transaction/message.rs KEYED_PREFIX
  KeyedMessagePrefix = "/LEE/v0.4/KeyedMessage/Public/\x00\x00"
  # lez/common/src/transaction.rs LeeTransaction::Public
  PublicTransactionTag = 0'u8
  # lee/state_machine/src/transaction_message.rs PublicAccountEvidence::Pda
  PdaEvidenceTag = 1'u8
  # The max fee covers the base fee after this number of full blocks.
  # lez/wallet/src/config.rs default_fee_headroom_blocks
  FeeHeadroomBlocks = 5
  # lez/programs/fee/core/src/market.rs BASE_FEE_EXEC_MAX
  BaseFeeExecMax = high(uint64) div 10_000_000
  # lez/programs/fee/core/src/market.rs BASE_FEE_STOR_MAX
  BaseFeeStorMax = high(uint64) div 1_000_000

func cmp(a, b: AccountId): int =
  for i in 0 ..< a.len:
    if a[i] != b[i]:
      return cmp(a[i], b[i])

  0

func cmp(a, b: Actor): int =
  let byAccount = cmp(a.accountId, b.accountId)
  if byAccount != 0: byAccount else: cmp(a.programAccountId, b.programAccountId)

func u32LE(length: int): seq[byte] =
  @(length.uint32.toBytesLE)

# Encodes the message in borsh, as LEZ does: a u32 length before each map, set and
# vector, and the keys of the maps and sets in ascending order.
# lee/state_machine/src/public_transaction/message.rs Message
proc encode(message: Message): seq[byte] =
  let
    actors = message.actors.sorted(
      proc(a, b: (Actor, Authority)): int =
        cmp(a[0], b[0])
    )
    nonces = message.nonces.sorted(
      proc(a, b: (AccountId, uint64)): int =
        cmp(a[0], b[0])
    )

  # public_context: the actors, the authorized accounts (the accounts of the nonces),
  # no promotions and no private signers
  var bytes = u32LE(actors.len)

  for (actor, authority) in actors:
    bytes.add(actor.accountId)
    bytes.add(actor.programAccountId)
    bytes.add(ord(authority).byte)

  bytes.add(u32LE(nonces.len))

  for (accountId, _) in nonces:
    bytes.add(accountId)

  bytes.add(u32LE(0))
  bytes.add(u32LE(0))
  # execution: the root call
  bytes.add(message.to.accountId)
  bytes.add(message.to.programAccountId)
  bytes.add(u32LE(message.messageData.len))
  bytes.add(message.messageData)
  # nonces: each one a u128
  bytes.add(u32LE(nonces.len))

  for (accountId, nonce) in nonces:
    bytes.add(accountId)
    bytes.add(nonce.u128.toBytesLE)

  if message.fee.isSome:
    let fee = message.fee.get()
    bytes.add(1'u8)
    bytes.add(fee.payer)
    bytes.add(fee.gasLimit.toBytesLE)
    bytes.add(fee.tip.toBytesLE)
    bytes.add(fee.maxFee.toBytesLE)
  else:
    bytes.add(0'u8)

  bytes.add(u32LE(message.admissionEvidence.len))

  for evidence in message.admissionEvidence:
    bytes.add(PdaEvidenceTag)
    bytes.add(evidence.program)
    bytes.add(evidence.seed)

  bytes

# Returns the 32 bytes that the signer signs.
# lee/state_machine/src/transaction_message.rs message_with_keys and hash_with_keys
func messageWithKeys(
    messageBytes: seq[byte], zone: ZoneId, nextKeyState: SigningKeyState
): array[32, byte] =
  let messageHash = sha256.digest(MessagePrefix.toBytes & messageBytes).data
  sha256.digest(KeyedMessagePrefix.toBytes & @zone & @messageHash & @nextKeyState).data

proc signTransaction*(
    message: Message, secret: PublicAccountSecret, nonce: uint64, zone: ZoneId
): seq[byte] =
  ## Returns the transaction signed with the key of the given nonce, ready to send to
  ## LEZ.

  let
    messageBytes = encode(message)
    key = signingKey(secret, nonce)
    nextKeyState = keyState(secret, nonce + 1)

  var auxRand: array[32, byte]

  if randomBytes(auxRand) != auxRand.len:
    raiseAssert "the OS gives no random bytes to sign"

  let signature = key.signSchnorr(
    messageWithKeys(messageBytes, zone, nextKeyState), Opt.some(auxRand)
  )
  # lee/state_machine/src/signature/signing_keys.rs Signer::auth_data
  # Before the first transaction, LEZ doesn't know the key state of the account, so
  # at nonce 0 the auth data starts with the key state of nonce 0.
  var authData: seq[byte]

  if nonce == 0:
    authData.add(keyState(secret, 0))

  authData.add(signature.toRaw)
  authData.add(key.toPublicKey().toXOnly().toRaw)

  # A PublicTransaction is the message, then a witness set of one entry.
  @[PublicTransactionTag] & messageBytes & u32LE(1) & u32LE(authData.len) & authData &
    @nextKeyState

# Returns the base fee after FeeHeadroomBlocks full blocks. After each full block, the
# base fee rises by 1/8, at least by 1, up to its maximum.
# lez/wallet/src/lib.rs base_fee_ceilings
# lez/programs/fee/core/src/market.rs next_base_fee
func baseFeeCeiling(baseFee, maxBaseFee: uint64): UInt128 =
  var fee = baseFee.u128

  for _ in 1 .. FeeHeadroomBlocks:
    fee = min(maxBaseFee.u128, fee + max(1.u128, fee div 8.u128))

  fee

proc maxFee*(baseFeeExec, baseFeeStor, gasLimit, wireBytes: uint64): UInt128 =
  ## Returns the highest fee that the payer accepts for the transaction. wireBytes is
  ## the size of the signed transaction.

  # lez/programs/fee/core/src/assess.rs fee_for, with no tip
  gasLimit.u128 * baseFeeCeiling(baseFeeExec, BaseFeeExecMax) +
    wireBytes.u128 * baseFeeCeiling(baseFeeStor, BaseFeeStorMax)
