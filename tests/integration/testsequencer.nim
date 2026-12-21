import std/os

import pkg/chronos/unittest2/asynctests

import lez_wallet/client

const
  ComposeFile = currentSourcePath.parentDir / "compose.yml"
  LogFile = currentSourcePath.parentDir / "logs" / "sequencer.log"
  SequencerUrl = "http://127.0.0.1:13040"

  # The secrets of the 2 accounts that have tokens in sequencer_config.json.
  # lez/testnet_initial_state/src/lib.rs PRIVATE_KEY_PUB_ACC_A
  SenderSecret: PublicAccountSecret = [
    16'u8, 162, 106, 154, 236, 125, 52, 184, 35, 100, 238, 174, 69, 197, 41, 77, 187,
    10, 118, 75, 0, 11, 148, 238, 185, 181, 133, 17, 220, 72, 124, 77,
  ]
  # lez/testnet_initial_state/src/lib.rs PRIVATE_KEY_PUB_ACC_B
  RecipientSecret: PublicAccountSecret = [
    113'u8, 121, 64, 177, 204, 85, 229, 214, 178, 6, 109, 191, 29, 154, 63, 38, 242, 18,
    244, 219, 8, 208, 35, 136, 23, 127, 207, 237, 216, 169, 190, 27,
  ]

  # lee/state_machine/core/src/native_token.rs NATIVE_TOKEN_PROGRAM_ID
  NativeTokenProgramId = default(AccountId)
  # lee/state_machine/core/src/native_token.rs Message::Transfer
  TransferTag = 0'u8

proc compose(action: string) =
  let command = "podman-compose -f " & quoteShell(ComposeFile) & " " & action
  doAssert execShellCmd(command) == 0, "command failed: " & command

proc waitForSequencer(client: SequencerClient) {.async.} =
  ## Waits until the sequencer answers.
  for _ in 1 .. 60:
    if (await client.getZoneId()).isOk:
      return

    await sleepAsync(1.seconds)

  raiseAssert "the sequencer doesn't answer after 60 seconds"

proc waitForReceipt(
    client: SequencerClient, hash: string
): Future[TransactionReceipt] {.async.} =
  ## Waits until the transaction is in a block, and returns its result.
  for _ in 1 .. 60:
    let receipt = (await client.getTransactionReceipt(hash)).tryGet()

    if receipt.isSome:
      return receipt.get()

    await sleepAsync(1.seconds)

  raiseAssert "the transaction is not in a block after 60 seconds"

proc transfer(
    client: SequencerClient, nonce: uint64
): Future[TransactionReceipt] {.async.} =
  ## Sends 100 tokens from the sender to the recipient, and waits for the result.
  let
    zone = (await client.getZoneId()).tryGet()
    feeState = (await client.getFeeState()).tryGet()
    recipientId = publicAccountId(RecipientSecret)
    sender = Actor(
      accountId: publicAccountId(SenderSecret), programAccountId: NativeTokenProgramId
    )
    recipient = Actor(accountId: recipientId, programAccountId: NativeTokenProgramId)

  var message = Message(
    actors: @[(sender, Authority.Signer), (recipient, Authority.None)],
    to: sender,
    messageData: @[TransferTag] & @recipientId & @(100.u128.toBytesLE),
    signer: sender.accountId,
    nonce: nonce,
    # lez/wallet/src/lib.rs DEFAULT_GAS_LIMIT
    gasLimit: 10_000_000,
  )

  # The max fee depends on the size of the signed transaction. So we sign it once to
  # know its size, then we sign it again with the max fee.
  let size = signTransaction(message, SenderSecret, zone).len.uint64
  message.maxFee =
    maxFee(feeState.baseFeeExecution, feeState.baseFeeStorage, message.gasLimit, size)

  let
    signed = signTransaction(message, SenderSecret, zone)
    hash = (await client.sendTransaction(signed)).tryGet()

  await client.waitForReceipt(hash)

suite "LEZ sequencer":
  setup:
    let client = SequencerClient.new(SequencerUrl)
    compose("up -d")

  teardown:
    waitFor client.close()
    createDir(LogFile.parentDir)
    compose("logs > " & quoteShell(LogFile) & " 2>&1")
    compose("down -v")

  asyncTest "the sequencer accepts 2 transfers in a row":
    await client.waitForSequencer()

    # The second transfer is signed with a new key: the sequencer checks it with the
    # hash that it received in the first transfer.
    let
      first = await client.transfer(nonce = 0)
      second = await client.transfer(nonce = 1)

    check:
      first.success
      second.success
