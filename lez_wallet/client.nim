{.push raises: [].}

import std/json

import pkg/chronos
import pkg/chronos/apps/http/httpclient
import pkg/results
import pkg/stew/base58
import pkg/stew/base64
import pkg/stew/byteutils
import pkg/stew/endians2

import ./transaction

export chronos, results
export AccountId, PdaSeed, PublicAccountSecret, publicAccountId, publicPdaId
export Actor, Authority, PdaEvidence

# The maximum time of one call to the sequencer, the same as in the LEZ wallet.
const CallTimeout = 60.seconds

const
  # The LEZ clock: lez/programs/clock/core/src/lib.rs clock_actor
  # Example with the same 2 values:
  # https://github.com/logos-blockchain/lez-programs/blob/9b6f33b2d6efc1350d9791bd7233ec4de4debc88/README.md?plain=1#L187
  #
  # The account of the clock, 4BdcjoXkq786TMWcBGGHqcxeLYMZmn17rL4eM9ZyRWNT in base58
  ClockAccountId =
    AccountId.fromHex("2f4c455a2f436c6f636b50726f6772616d4163636f756e742f30303030303030")
  # The program of the clock, 7timEoFDdtDAjQdKWNB5GFAHBAtZy6j1hfu6UKvjoki2 in base58
  ClockProgramId =
    AccountId.fromHex("6665f6ce0a5369cce2cc5a6fd71fb08e4a4404d58420b1f82d690fd343f66147")

type
  SequencerClientRef* = ref object
    url: string
    session: HttpSessionRef

  FeeState = object
    ## The 2 prices of LEZ, which can change at each block.

    # The price of one unit of gas.
    baseFeeExecution: uint64

    # The price of one byte of the transaction.
    baseFeeStorage: uint64

  TransactionReceipt* = object
    ## The result of a transaction that is in a block.
    ## When success is false, the transaction did nothing, but its fee is still paid and
    ## its nonce is used.
    success*: bool

proc new*(_: type SequencerClientRef, url: string): SequencerClientRef =
  SequencerClientRef(url: url, session: HttpSessionRef.new())

proc close*(self: SequencerClientRef): Future[void] {.async: (raises: []).} =
  await self.session.closeWait()

proc call(
    self: SequencerClientRef, rpcMethod: string, params: JsonNode
): Future[Result[JsonNode, ref CatchableError]] {.async: (raises: [CancelledError]).} =
  ## Calls a method of the sequencer with JSON-RPC, and returns its result.
  let
    body = $(%*{"jsonrpc": "2.0", "id": 1, "method": rpcMethod, "params": params})
    request = HttpClientRequestRef.post(
      self.session,
      self.url,
      headers = @[("Content-Type", "application/json")],
      body = body,
    ).valueOr:
      return err(newException(CatchableError, "Invalid sequencer URL: " & error))

  let response =
    try:
      await request.fetch().wait(CallTimeout)
    except AsyncTimeoutError:
      return err(newException(CatchableError, "The sequencer took too long to answer"))
    except HttpError as error:
      return err(error)
    finally:
      await request.closeWait()

  let text = string.fromBytes(response.data)

  if response.status != 200:
    return err(
      newException(
        CatchableError, "The sequencer answered HTTP " & $response.status & ": " & text
      )
    )

  try:
    let rpcResult = parseJson(text){"result"}

    # When the call fails, the sequencer sends an error in place of the result.
    if rpcResult.isNil:
      return err(newException(CatchableError, rpcMethod & " failed: " & text))

    ok(rpcResult)
  except CatchableError as error:
    err(error)

proc getZoneId(
    self: SequencerClientRef
): Future[Result[ZoneId, ref CatchableError]] {.async: (raises: [CancelledError]).} =
  ## Returns the id of the zone, used to sign the transactions.
  let zone = (await self.call("getZoneId", newJArray())).valueOr:
    return err(error)

  try:
    # LEZ sends the zone id as a hex text.
    let hex = zone.to(string)
    ok(ZoneId.fromHex(hex))
  except ValueError as error:
    err(error)

proc getFeeState(
    self: SequencerClientRef
): Future[Result[FeeState, ref CatchableError]] {.async: (raises: [CancelledError]).} =
  ## Returns the current prices.
  let feeState = (await self.call("getFeeState", newJArray())).valueOr:
    return err(error)

  try:
    ok(
      FeeState(
        baseFeeExecution: feeState{"base_fee_exec"}.to(uint64),
        baseFeeStorage: feeState{"base_fee_stor"}.to(uint64),
      )
    )
  except ValueError as error:
    err(error)

proc getAccountNonce(
    self: SequencerClientRef, accountId: AccountId
): Future[Result[uint64, ref CatchableError]] {.async: (raises: [CancelledError]).} =
  ## Returns the nonce to use in the next transaction of the account.
  let
    # LEZ takes a list of accounts and returns a list of nonces.
    params = %*[[Base58.encode(accountId)]]
    nonces = (await self.call("getAccountsNonces", params)).valueOr:
      return err(error)

  try:
    ok(nonces{0}.to(uint64))
  except ValueError as error:
    err(error)

proc sendTransaction(
    self: SequencerClientRef, transaction: seq[byte]
): Future[Result[string, ref CatchableError]] {.async: (raises: [CancelledError]).} =
  ## Sends a signed transaction and returns its hash.
  let
    params = %*[Base64Pad.encode(transaction)]
    hash = (await self.call("sendTransaction", params)).valueOr:
      return err(error)

  try:
    ok(hash.to(string))
  except ValueError as error:
    err(error)

proc sendPublicTransaction*(
    self: SequencerClientRef,
    secret: PublicAccountSecret,
    actors: seq[(Actor, Authority)],
    to: Actor,
    messageData: seq[byte],
    gasLimit: uint64,
    pdaEvidence: PdaEvidence,
): Future[Result[string, ref CatchableError]] {.async: (raises: [CancelledError]).} =
  ## Signs a transaction with `secret`, sends it and returns its hash.
  ## The account of `secret` pays for the transaction.
  ## The actor of `to` must be in `actors`. If not, LEZ drops the transaction.
  ## If the transaction fails, LEZ can charge all of `gasLimit`, even the gas not used.
  ## Call `getTransactionReceipt` to get its result.
  let
    signer = publicAccountId(secret)
    zone = (await self.getZoneId()).valueOr:
      return err(error)
    feeState = (await self.getFeeState()).valueOr:
      return err(error)
    nonce = (await self.getAccountNonce(signer)).valueOr:
      return err(error)

  var message = Message(
    actors: actors,
    to: to,
    messageData: messageData,
    signer: signer,
    nonce: nonce,
    gasLimit: gasLimit,
    pdaEvidence: pdaEvidence,
  )

  message.maxFee = maxFee(
    feeState.baseFeeExecution,
    feeState.baseFeeStorage,
    gasLimit,
    transactionSize(message),
  )

  let transaction = signTransaction(message, secret, zone)

  await self.sendTransaction(transaction)

proc getTransactionReceipt*(
    self: SequencerClientRef, hash: string
): Future[Result[Opt[TransactionReceipt], ref CatchableError]] {.
    async: (raises: [CancelledError])
.} =
  ## Returns the result of the transaction, or none when it is not in a block.
  ## LEZ can accept a transaction and drop it later without an error, so don't wait
  ## forever for the result.
  let receipt = (await self.call("getTransactionReceipt", %*[hash])).valueOr:
    return err(error)

  if receipt.kind == JNull:
    return ok(Opt.none(TransactionReceipt))

  try:
    ok(Opt.some(TransactionReceipt(success: receipt{"success"}.to(bool))))
  except ValueError as error:
    err(error)

proc getAccountData*(
    self: SequencerClientRef, actor: Actor
): Future[Result[seq[byte], ref CatchableError]] {.async: (raises: [CancelledError]).} =
  ## Returns the account data, or empty when the account doesn't exist or doesn't have
  ## data.
  let
    programAccountId = Base58.encode(actor.programAccountId)
    params =
      %*[
        {
          "account_id": Base58.encode(actor.accountId),
          "program_account_id": programAccountId,
        }
      ]
    account = (await self.call("getAccountView", params)).valueOr:
      return err(error)

  # The account doesn't exist.
  if account.kind == JNull:
    return ok(newSeq[byte]())

  try:
    # Example: {"data": {"actor_states": {"<program id>": [15, 111, 0]}}}
    let actorStates = account{"data", "actor_states"}
    ok(actorStates{programAccountId}.to(seq[byte]))
  except ValueError as error:
    err(error)

proc getClockTime*(
    self: SequencerClientRef
): Future[Result[uint64, ref CatchableError]] {.async: (raises: [CancelledError]).} =
  ## Returns the time of the LEZ clock, in milliseconds since 1970 (Unix time).
  let
    clock = Actor(accountId: ClockAccountId, programAccountId: ClockProgramId)
    data = (await self.getAccountData(clock)).valueOr:
      return err(error)

  if data.len != 16:
    return err(
      newException(CatchableError, "The clock has " & $data.len & " bytes, not 16")
    )

  # The block id on 8 bytes, then the time on 8 bytes.
  ok(uint64.fromBytesLE(data[8 .. 15]))
