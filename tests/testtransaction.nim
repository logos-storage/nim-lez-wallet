import std/algorithm
import std/sequtils

import pkg/stew/byteutils
import pkg/stint
import pkg/unittest2

import lez_wallet/transaction {.all.}

func filled(value: byte): array[32, byte] =
  var bytes: array[32, byte]
  bytes.fill(value)
  bytes

const
  account = filled(42)
  program = filled(0)

  # The bytes of the message used in the LEZ tests, up to the nonces.
  # lee/state_machine/src/public_transaction/message.rs
  # a_public_message_has_a_pinned_layout_and_hash
  messageStart = concat(
    @[1'u8, 0, 0, 0],
    @account,
    @program,
    @[1'u8], # actors: one signer
    @[1'u8, 0, 0, 0],
    @account, # accounts that sign
    @[0'u8, 0, 0, 0], # promotions
    @[0'u8, 0, 0, 0], # private signers
    @account,
    @program, # to
    @[1'u8, 0, 0, 0],
    @[0'u8], # message data
    @[1'u8, 0, 0, 0],
    @account, # nonces: the account, then its nonce
    @[1'u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
  )

suite "LEZ public transaction":
  test "encode computes the right bytes":
    # LEZ reads the fields in a fixed order, so our bytes must be the same as theirs.
    # The start of the message and the PDA evidence come from two LEZ tests:
    # lee/state_machine/src/public_transaction/message.rs
    # a_public_message_has_a_pinned_layout_and_hash
    # lee/state_machine/src/privacy_preserving_transaction/message.rs
    # a_privacy_preserving_message_has_a_pinned_layout_and_hash
    let
      seed = filled(1)
      pdaEvidence = concat(@[1'u8, 0, 0, 0], @[1'u8], @program, @seed)
      actor = Actor(accountId: account, programAccountId: program)
      message = Message(
        actors: @[(actor, Authority.Signer)],
        to: actor,
        messageData: @[0'u8],
        signer: account,
        nonce: 1,
        pdaEvidence: PdaEvidence(program: program, seed: seed),
      )
      bytes = encode(message)

    # No LEZ test gives the bytes of a message with a fee, so we don't check the bytes of
    # the fee.
    check bytes[0 ..< messageStart.len] == messageStart
    check bytes[^pdaEvidence.len .. ^1] == pdaEvidence

  test "hashToSign computes the right value":
    # lee/state_machine/src/public_transaction/message.rs
    # message_with_keys_has_known_answers
    var nextKeyState: SigningKeyState
    nextKeyState[1 .. 32] = filled(7)

    let
      # The message of the LEZ test has no fee and no PDA.
      messageBytes = messageStart & @[0'u8, 0, 0, 0, 0]
      zone = filled(0)

    check hashToSign(messageBytes, zone, nextKeyState).toHex() ==
      "17129c53b9df268ef9ca62845d71543b0b13ccec7c8443cadb86b2d87e25a19d"

  test "transactionSize computes the right value":
    # The first transaction is bigger, because it also contains the hash of its own
    # public key.
    let
      secret = filled(7)
      zone = filled(0)
      first = Message(signer: account, nonce: 0)
      second = Message(signer: account, nonce: 1)

    check transactionSize(first) == signTransaction(first, secret, zone).len.uint64
    check transactionSize(second) == signTransaction(second, secret, zone).len.uint64

suite "LEZ max fee":
  test "maxFee computes the right value":
    # lez/wallet/src/lib.rs base_fee_ceilings: 64 climbs to 114, 8 climbs to 13
    let
      baseFeeExecution = 64'u64
      baseFeeStorage = 8'u64
      gasLimit = 50_000'u64
      wireBytes = 400'u64

    check maxFee(baseFeeExecution, baseFeeStorage, gasLimit, wireBytes) == 5_705_200.u128
