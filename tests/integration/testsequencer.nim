import std/algorithm
import std/os

import pkg/chronos/unittest2/asynctests
import pkg/stint

import ../../lez_wallet/client {.all.}

const
  ComposeFile = currentSourcePath.parentDir / "compose.yml"
  LogFile = currentSourcePath.parentDir / "logs" / "sequencer.log"
  SequencerUrl = "http://127.0.0.1:13040"

  # The secret of the account that has tokens in sequencer_config.json.
  # lez/testnet_initial_state/src/lib.rs PRIVATE_KEY_PUB_ACC_A
  SenderSecret: PublicAccountSecret = [
    16'u8, 162, 106, 154, 236, 125, 52, 184, 35, 100, 238, 174, 69, 197, 41, 77, 187,
    10, 118, 75, 0, 11, 148, 238, 185, 181, 133, 17, 220, 72, 124, 77,
  ]

  # lee/state_machine/core/src/native_token.rs NATIVE_TOKEN_PROGRAM_ID
  NativeTokenProgramId = default(AccountId)
  # lee/state_machine/core/src/native_token.rs Message::Transfer
  TransferTag = 0'u8

func filled(value: byte): array[32, byte] =
  var bytes: array[32, byte]
  bytes.fill(value)
  bytes

proc compose(action: string) =
  let command = "podman-compose -f " & quoteShell(ComposeFile) & " " & action
  doAssert execShellCmd(command) == 0, "command failed: " & command

proc waitForSequencer(
    client: SequencerClientRef
) {.async: (raises: [CancelledError]).} =
  ## Waits until the sequencer answers.
  for _ in 1 .. 60:
    if (await client.getZoneId()).isOk:
      return

    await sleepAsync(1.seconds)

  raiseAssert "the sequencer doesn't answer after 60 seconds"

proc waitForReceipt(
    client: SequencerClientRef, hash: string
): Future[TransactionReceipt] {.async: (raises: [CatchableError]).} =
  ## Waits until the transaction is in a block, and returns its result.
  for _ in 1 .. 60:
    let receipt = (await client.getTransactionReceipt(hash)).tryGet()

    if receipt.isSome:
      return receipt.get()

    await sleepAsync(1.seconds)

  raiseAssert "the transaction is not in a block after 60 seconds"

proc transfer(
    client: SequencerClientRef,
    pdaEvidence = PdaEvidence(program: filled(2), seed: filled(1)),
): Future[string] {.async: (raises: [CatchableError]).} =
  ## Sends 100 tokens from the sender to a PDA, and returns the transaction hash.
  ## The first transfer creates the PDA, like the first registration of a name.
  let
    recipientId = publicPdaId(pdaEvidence.program, pdaEvidence.seed)
    sender = Actor(
      accountId: publicAccountId(SenderSecret), programAccountId: NativeTokenProgramId
    )
    recipient = Actor(accountId: recipientId, programAccountId: NativeTokenProgramId)

    sent = await client.sendPublicTransaction(
      secret = SenderSecret,
      actors = @[(sender, Authority.Signer), (recipient, Authority.None)],
      to = sender,
      messageData = @[TransferTag] & @recipientId & @(100.u128.toBytesLE),
      # lez/wallet/src/lib.rs DEFAULT_GAS_LIMIT
      gasLimit = 10_000_000,
      pdaEvidence = pdaEvidence,
    )

  sent.tryGet()

suite "LEZ sequencer":
  setup:
    let client = SequencerClientRef.new(SequencerUrl)

    # An interrupted test leaves its sequencer running, so we remove it first.
    compose("down -v")
    compose("up -d")

  teardown:
    waitFor client.close()
    createDir(LogFile.parentDir)
    compose("logs > " & quoteShell(LogFile) & " 2>&1")
    compose("down -v")

  asyncTest "the sequencer accepts 2 transfers to a new PDA":
    await client.waitForSequencer()

    # Each transaction is signed with a new key. We send 2 transfers to check that LEZ
    # accepts the second key too.
    let
      firstHash = await client.transfer()
      firstReceipt = await client.waitForReceipt(firstHash)

    check firstReceipt.success

    let
      secondHash = await client.transfer()
      secondReceipt = await client.waitForReceipt(secondHash)

    check secondReceipt.success

  asyncTest "the sequencer accepts a transfer to a new PDA":
    await client.waitForSequencer()

    # LEZ accepts a new PDA only with its evidence: the program and the seed.
    # It checks that their hash is the account id of the PDA, but not that the program
    # exists.
    # So this test uses a dummy program id and seed.
    var evidence: PdaEvidence
    evidence.program[0] = 1
    evidence.seed[0] = 2

    let
      hash = await client.transfer(evidence)
      receipt = await client.waitForReceipt(hash)

    check receipt.success

  asyncTest "getAccountData returns the data of a PDA":
    await client.waitForSequencer()

    let
      pda = PdaEvidence(program: filled(2), seed: filled(1))
      # Sends 100 tokens to the PDA.
      hash = await client.transfer(pda)

    discard await client.waitForReceipt(hash)

    let
      recipient = Actor(
        accountId: publicPdaId(pda.program, pda.seed),
        programAccountId: NativeTokenProgramId,
      )
      data = (await client.getAccountData(recipient)).tryGet()

    # The data is the balance of the PDA.
    check data == @(100.u128.toBytesLE)

  asyncTest "getAccountData returns empty data for an account that doesn't exist":
    await client.waitForSequencer()

    let
      missing = Actor(accountId: filled(9), programAccountId: NativeTokenProgramId)
      data = (await client.getAccountData(missing)).tryGet()

    check data.len == 0

  asyncTest "getClockTime returns the time of the clock":
    await client.waitForSequencer()

    # The clock is updated at each block, so we wait for a transfer to be in a new block.
    let
      timeBefore = (await client.getClockTime()).tryGet()
      hash = await client.transfer()

    discard await client.waitForReceipt(hash)

    let timeAfter = (await client.getClockTime()).tryGet()

    # The sequencer creates a block every 2 seconds. As a precaution, we check that the
    # clock moved by more than 1 second, to be sure that we check after a new block is
    # created.
    check timeAfter > timeBefore + 1000
