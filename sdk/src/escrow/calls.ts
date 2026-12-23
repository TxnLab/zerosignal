/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

// Escrow app calls a host adds to a group of its own. AlgodEscrowChain signs
// and sends each of its calls as the payer; a host that needs an escrow call
// beside its own legs, with other signers, in one atomic group (ZeroSignal
// Connect's fund, revoke and sweep groups) adds it with these instead, so the
// method, the box references, the read budget and the on-complete come from
// here and not from a copy. Fees are the caller's: these set none, since a
// group's fee usually rides on one leg.

import algosdk, {
    type ABIMethod,
    type AtomicTransactionComposer,
    OnApplicationComplete,
    type SuggestedParams,
    type TransactionSigner,
} from 'algosdk'
import { tombstoneBoxKey } from '@txnlab/zs-proto/escrow'

import { ESCROW_METHOD_SIGNATURES } from './generated/abi.js'

const methods = new Map<string, ABIMethod>()

/**
 * The escrow method `name`, from the signatures generated from the ARC-56 this
 * SDK was built against. Throws for a name that ARC-56 lacks, so a host built
 * against an SDK older than a method stops at the lookup rather than sending
 * a call the app cannot route.
 */
export function escrowMethod(name: string): ABIMethod {
    let m = methods.get(name)
    if (m === undefined) {
        const sig = ESCROW_METHOD_SIGNATURES[name]
        if (sig === undefined) throw new Error(`escrow: unknown method "${name}"`)
        m = algosdk.ABIMethod.fromSignature(sig)
        methods.set(name, m)
    }
    return m
}

/**
 * The box references every escrow call carries: four cover a program at the
 * AVM's 16 KB cap, and the fifth the boxes a call reads, which together fit in
 * one reference's share.
 */
const READ_BUDGET_REFS = 5

/** The AVM's limit on one app call's references of every kind: accounts, assets, apps and boxes together. */
const MAX_APP_CALL_REFS = 8

/**
 * The box references for an escrow call naming `names` (Go's WithReadBudget):
 * those, then enough empty references to make five, or as many as fit beside
 * `otherRefs`, the call's account, asset and app references.
 *
 * The escrow's programs exceed the 8,192 bytes an app had before consensus v42
 * let an update add pages, and algod charges every byte past that, and every
 * byte of the boxes read, against the read budget of each group that can reach
 * the app. That budget is 2,048 bytes per box reference in the group,
 * empty-named ones included, so a call with too few is refused with "read
 * budget exceeded", simulated or not. The count is fixed at what the largest
 * program needs rather than sized to today's: the contract then grows without
 * breaking payers that haven't upgraded.
 */
export function withReadBudget(names: readonly Uint8Array[] = [], otherRefs = 0): algosdk.BoxReference[] {
    const refs = names.map((name) => ({ appIndex: 0, name }))
    const want = Math.min(READ_BUDGET_REFS, MAX_APP_CALL_REFS - otherRefs)
    while (refs.length < want) refs.push({ appIndex: 0, name: new Uint8Array() })
    return refs
}

/** What every escrow call needs: the app, who sends it, who signs it, and its params (fee included). */
export interface EscrowCallParams {
    appId: bigint
    sender: string
    signer: TransactionSigner
    suggestedParams: SuggestedParams
}

/**
 * The payment an escrow call takes as its ABI transaction argument. Its
 * receiver is always the app's address, so it is not a field.
 */
export interface EscrowPayment {
    sender: string
    signer: TransactionSigner
    amount: bigint
    suggestedParams: SuggestedParams
}

function paymentToApp(appId: bigint, p: EscrowPayment): algosdk.TransactionWithSigner {
    return {
        txn: algosdk.makePaymentTxnWithSuggestedParamsFromObject({
            sender: p.sender,
            receiver: algosdk.getApplicationAddress(appId),
            amount: p.amount,
            suggestedParams: p.suggestedParams,
        }),
        signer: p.signer,
    }
}

/**
 * Adds `depositMbr(pay)void`: the payment into the sender's prepaid ticket
 * pool, then the call, opting the sender into the app first when `optIn`.
 */
export function addDepositMbr(
    atc: AtomicTransactionComposer,
    c: EscrowCallParams & { payment: EscrowPayment; optIn: boolean },
): void {
    if (c.payment.amount <= 0n) throw new Error('escrow: depositMbr amount must be > 0')
    atc.addMethodCall({
        appID: c.appId,
        method: escrowMethod('depositMbr'),
        methodArgs: [paymentToApp(c.appId, c.payment)],
        sender: c.sender,
        signer: c.signer,
        suggestedParams: c.suggestedParams,
        onComplete: c.optIn ? OnApplicationComplete.OptInOC : OnApplicationComplete.NoOpOC,
        boxes: withReadBudget(),
    })
}

/**
 * Adds `closeDeposit()void` as a CloseOut: the app pays the sender's pool back
 * to it by one inner payment, whose fee the group must cover.
 */
export function addCloseDeposit(atc: AtomicTransactionComposer, c: EscrowCallParams): void {
    atc.addMethodCall({
        appID: c.appId,
        method: escrowMethod('closeDeposit'),
        methodArgs: [],
        sender: c.sender,
        signer: c.signer,
        suggestedParams: c.suggestedParams,
        onComplete: OnApplicationComplete.CloseOutOC,
        boxes: withReadBudget(),
    })
}

/**
 * Adds `setTombstone(pay)void`: the payment of the tombstone's MBR
 * (`mbrForTombstone`), then the call that writes the sender's tombstone box.
 * Only the account the tombstone is for can send it, and the contract refuses
 * a second one. Nothing deletes a tombstone, so its MBR never comes back.
 *
 * The call carries no note, lease, rekey or foreign reference, and its box as
 * a box reference, not an access list, so a signer can rebuild exactly these
 * bytes and refuse any others. Its rebuild must include the four empty
 * references `withReadBudget` adds after the box: a change to their number
 * makes such a signer refuse the call until it changes too.
 */
export function addSetTombstone(
    atc: AtomicTransactionComposer,
    c: EscrowCallParams & { payment: EscrowPayment },
): void {
    if (c.payment.amount <= 0n) throw new Error('escrow: setTombstone payment must be > 0')
    atc.addMethodCall({
        appID: c.appId,
        method: escrowMethod('setTombstone'),
        methodArgs: [paymentToApp(c.appId, c.payment)],
        sender: c.sender,
        signer: c.signer,
        suggestedParams: c.suggestedParams,
        onComplete: OnApplicationComplete.NoOpOC,
        boxes: withReadBudget([tombstoneBoxKey(c.sender)]),
    })
}
