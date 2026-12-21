import std/algorithm
import std/options
import std/sequtils

import pkg/nimcrypto/sha2
import pkg/secp256k1
import pkg/stew/byteutils
import pkg/stew/endians2
import pkg/stint
import pkg/unittest2

import lez_wallet/keys
import lez_wallet/transaction

# lee/state_machine/src/public_transaction/message.rs PREFIX and KEYED_PREFIX
const
  MessagePrefix = "/LEE/v0.3/Message/Public/\x00\x00\x00\x00\x00\x00\x00"
  KeyedMessagePrefix = "/LEE/v0.4/KeyedMessage/Public/\x00\x00"

func filled(value: byte): array[32, byte] =
  var bytes: array[32, byte]
  bytes.fill(value)
  bytes

func u32le(value: int): seq[byte] =
  @(value.uint32.toBytesLE)

func u128le(value: uint64): seq[byte] =
  @(value.toBytesLE) & newSeq[byte](8)

proc xOnlyKey(secret: PublicAccountSecret, nonce: uint64): seq[byte] =
  @(signingKey(secret, nonce).toPublicKey().toXOnly().toRaw())

# lee/state_machine/src/transaction_message.rs message_with_keys and hash_with_keys
proc messageWithKeys(
    messageBytes: openArray[byte], zone: ZoneId, next: openArray[byte]
): array[32, byte] =
  let messageHash = sha256.digest(MessagePrefix.toBytes & @messageBytes).data
  sha256.digest(KeyedMessagePrefix.toBytes & @zone & @messageHash & @next).data

# lee/state_machine/src/public_transaction/message.rs pinned_message, at any nonce
proc pinnedMessage(nonce: uint64): Message =
  let to = Actor(accountId: filled(42), programAccountId: filled(0))

  Message(
    actors: @[(to, Authority.Signer)],
    to: to,
    messageData: @[0'u8],
    nonces: @[(to.accountId, nonce)],
    fee: none(FeeDeclaration),
    admissionEvidence: @[],
  )

suite "LEZ public transaction":
  let
    secret = filled(7)
    zone = filled(9)
    # lee/state_machine/src/public_transaction/message.rs
    # a_public_message_has_a_pinned_layout_and_hash: 239 bytes
    pinnedMessageBytes = concat(
      u32le(1), @(filled(42)), @(filled(0)), @[1'u8], # actors: one signer
      u32le(1), @(filled(42)), # authorized accounts
      u32le(0), # promotions
      u32le(0), # private signers
      @(filled(42)), @(filled(0)), u32le(1), @[0'u8], # root call
      u32le(1), @(filled(42)), u128le(1), # nonces
      @[0'u8], # fee: none
      u32le(0) # admission evidence
    )

  test "signTransaction gives the Public tag, then the message bytes LEZ pins":
    let signed = signTransaction(pinnedMessage(1), secret, 1, zone)

    check signed[0] == 0
    check signed[1 .. 239] == pinnedMessageBytes

  test "the witness set has one entry: signature, key of the nonce, next key state":
    let signed = signTransaction(pinnedMessage(1), secret, 1, zone)

    check signed.len == 377
    check signed[240 .. 243] == u32le(1) # one witness entry
    check signed[244 .. 247] == u32le(96) # auth data: signature 64 || key 32
    check signed[312 .. 343] == xOnlyKey(secret, 1)
    check signed[344 .. 376] == @(keyState(secret, 2))

  test "at nonce 0, the auth data starts with the initial key state":
    let signed = signTransaction(pinnedMessage(0), secret, 0, zone)

    check signed.len == 410
    check signed[244 .. 247] == u32le(129)
    check signed[248 .. 280] == @(keyState(secret, 0))
    check signed[345 .. 376] == xOnlyKey(secret, 0)

  test "the signature verifies over the message with the zone and the next key state":
    let
      signed = signTransaction(pinnedMessage(1), secret, 1, zone)
      messageBytes = signed[1 .. 239]
      signature = SkSchnorrSignature.fromRaw(signed[248 .. 311]).get()
      publicKey = signingKey(secret, 1).toPublicKey().toXOnly()

    # lee/state_machine/src/public_transaction/message.rs
    # message_with_keys_has_known_answers: zone 0 × 32, next key Schnorr 7 × 32
    check messageWithKeys(messageBytes, filled(0), @[0'u8] & @(filled(7))).toHex() ==
      "17129c53b9df268ef9ca62845d71543b0b13ccec7c8443cadb86b2d87e25a19d"
    check signature.verify(
      messageWithKeys(messageBytes, zone, keyState(secret, 2)), publicKey
    )

  test "signTransaction sorts the actors by account then program, and the nonces":
    let
      id1 = filled(1)
      id2 = filled(2)
      id3 = filled(3)
      message = Message(
        actors: @[
          (Actor(accountId: id2, programAccountId: id1), Authority.None),
          (Actor(accountId: id1, programAccountId: id3), Authority.Signer),
          (Actor(accountId: id1, programAccountId: id2), Authority.None),
        ],
        to: Actor(accountId: id1, programAccountId: id3),
        messageData: @[],
        nonces: @[(id3, 5'u64), (id1, 2'u64)],
        fee: none(FeeDeclaration),
        admissionEvidence: @[],
      )
      expected = concat(
        u32le(3), # actors
        @id1, @id2, @[0'u8],
        @id1, @id3, @[1'u8],
        @id2, @id1, @[0'u8],
        u32le(2), @id1, @id3, # authorized accounts: the accounts of the nonces
        u32le(0), # promotions
        u32le(0), # private signers
        @id1, @id3, u32le(0), # root call
        u32le(2), @id1, u128le(2), @id3, u128le(5), # nonces
        @[0'u8], # fee: none
        u32le(0) # admission evidence
      )
      signed = signTransaction(message, secret, 2, zone)

    check signed[1 .. expected.len] == expected

  test "signTransaction encodes the fee declaration and the PDA evidence":
    let
      payer = filled(4)
      program = filled(5)
      seed = filled(6)
      actor = Actor(accountId: payer, programAccountId: program)
      message = Message(
        actors: @[(actor, Authority.Signer)],
        to: actor,
        messageData: @[1'u8, 2, 3],
        nonces: @[(payer, 7'u64)],
        fee: some(
          FeeDeclaration(
            payer: payer, gasLimit: 50_000, tip: 3, maxFee: (1.u128 shl 64) + 2.u128
          )
        ),
        admissionEvidence: @[PdaEvidence(program: program, seed: seed)],
      )
      expected = concat(
        u32le(1), @payer, @program, @[1'u8], # actors
        u32le(1), @payer, # authorized accounts
        u32le(0), # promotions
        u32le(0), # private signers
        @payer, @program, u32le(3), @[1'u8, 2, 3], # root call
        u32le(1), @payer, u128le(7), # nonces
        @[1'u8], @payer, # fee: some, payer
        @(50_000'u64.toBytesLE), # gas limit
        @(3'u64.toBytesLE), # tip
        @[2'u8, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0], # max fee 2^64 + 2
        u32le(1), @[1'u8], @program, @seed # admission evidence: one PDA
      )
      signed = signTransaction(message, secret, 7, zone)

    check signed[1 .. expected.len] == expected

suite "LEZ max fee":
  test "maxFee prices the gas and the wire bytes at the base fees after 5 full blocks":
    # lez/wallet/src/lib.rs base_fee_ceilings: 64 climbs to 114, 8 climbs to 13
    check maxFee(64, 8, 50_000, 400) == 5_705_200.u128

  test "maxFee raises a base fee under 8 by 1 at each of the 5 full blocks":
    # lez/programs/fee/core/src/market.rs next_base_fee: a full block adds at least 1
    check maxFee(0, 0, 50_000, 400) == 252_000.u128

  test "maxFee keeps each base fee at its maximum and adds in 128 bits":
    # lez/programs/fee/core/src/market.rs BASE_FEE_EXEC_MAX and BASE_FEE_STOR_MAX
    check maxFee(1_844_674_407_370'u64, 18_446_744_073_709'u64, 10_000_000, 1_000_000) ==
      u128("36893488147409000000")
