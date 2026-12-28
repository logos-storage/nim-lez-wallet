# nim-lez-wallet

A small wallet for the [Logos Execution Zone](https://github.com/logos-blockchain/logos-execution-zone) (LEZ), written in Nim. A program can use it to sign and pay its own LEZ transactions.

> [!WARNING]
> It is NOT the official wallet lib. It is made for [Logos Storage](https://github.com/logos-storage/logos-storage-nim) with the minimal required features, and it follows the official wallet of LEZ v0.4.1. If you want to use the official wallet lib, check out [this one](https://github.com/logos-blockchain/logos-execution-zone/tree/v0.4.1/lez/wallet).

Features:

- It computes the id of an account from its secret.
- It signs a public transaction.
- It calls a LEZ sequencer to read the prices and the nonce of the account, to send the transaction and to read its result.
- It reads the account data and the time of the LEZ clock.

It doesn't create or store the secret of the account: the secret has to be provided by the application.

## Example

```nim
import lez_wallet/client

proc callProgram(
    secret: PublicAccountSecret, program: AccountId, seed: PdaSeed, data: seq[byte]
) {.async: (raises: [CatchableError]).} =
  let
    client = SequencerClientRef.new("http://127.0.0.1:13040")

    # The account that signs the transaction and pays for it.
    signer = publicAccountId(secret)

    # An actor is an account with the program to use.
    # Example: to send tokens, the account of the sender with the token program.
    signerActor = Actor(accountId: signer, programAccountId: program)

    # An account of the program. The transaction creates it if it doesn't exist.
    pdaActor = Actor(accountId: publicPdaId(program, seed), programAccountId: program)

    sent = await client.sendPublicTransaction(
      secret = secret,
      # All the actors that the transaction uses, each one only once.
      actors = @[(signerActor, Authority.Signer), (pdaActor, Authority.None)],
      # The actor to call.
      to = signerActor,
      # The parameters of the call. Each program defines its own format.
      # Example: to send tokens, the recipient and the amount.
      messageData = data,
      # The maximum quantity of gas that the transaction can use.
      gasLimit = 10_000_000,
      # Only used when the transaction creates the PDA.
      pdaEvidence = PdaEvidence(program: program, seed: seed),
    )
    
    hash = sent.tryGet()

    # None while the transaction is not in a block: call it again later.
    receipt = (await client.getTransactionReceipt(hash)).tryGet()

  if receipt.isSome:
    echo "Success: ", receipt.get().success

  await client.close()
```

The client can also read an account and the LEZ clock:

```nim
# Get the account data
let data = (await client.getAccountData(pdaActor)).tryGet()

# Get the time of the LEZ clock, in milliseconds since 1970
let time = (await client.getClockTime()).tryGet()
```

See [testsequencer.nim](tests/integration/testsequencer.nim) for a full example that transfers tokens.

## Limits

- It supports public transactions only.
- One account signs the transaction and pays for it.
- A transaction can create only one account, and this account must be a PDA.

## Tests

```bash
# Unit tests
nimble test

# Integration tests with a local LEZ sequencer, needs podman-compose
nimble testIntegration
```

## Format

```bash
# Needs nph 0.7.0, the version that the CI checks
nimble format
```
