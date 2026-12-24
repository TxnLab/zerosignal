/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

// Package escrow wraps the ZeroSignalEscrow smart contract (see
// algorand/contracts/ZeroSignalEscrow.algo.ts in zerosignal-contracts) with typed Go helpers used
// by both the proxy and the node. The ARC-56 JSON the puya-ts build
// emits is embedded into the binary so the Go surface can't drift from
// the contract: rebuild the contract → rebuild the Go binary → new
// method selectors.
//
// The wrapper is intentionally thin. Transaction composition goes
// through go-algorand-sdk/v2's AtomicTransactionComposer (see
// client.go); on-the-wire verification goes through VerifyOpenGroup
// (proxy-side, full 2-tx group) and VerifyOpenAppCall (node-side,
// app-call only — see verify.go). Everything else can be built from
// the raw abi.Method objects exposed here.
package escrow

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"

	"github.com/algorand/go-algorand-sdk/v2/abi"
)

// ZeroSignalEscrowARC56 is the ARC-56 JSON spec for the ZeroSignalEscrow
// contract, embedded at build time. The source of truth is
// algorand/contracts/artifacts/ZeroSignalEscrow.arc56.json in zerosignal-contracts;
// to refresh, run `pnpm build` in its algorand/, which copies the file here.
//
//go:embed ZeroSignalEscrow.arc56.json
var ZeroSignalEscrowARC56 []byte

// approvalErrorsJSON is the assert messages of approval programs other than the
// embedded ARC-56's, such as the next one an app is about to be updated to. The
// ARC-56 itself is synced only once that update is live, and a release has to be
// out before it. Written by `make update-approval-errors`.
//
//go:embed approval_errors.json
var approvalErrorsJSON []byte

type programErrors struct {
	// Program is the hex sha256 of the approval bytecode.
	Program string              `json:"program"`
	Errors  map[string][]uint64 `json:"errors"`
}

// arc56Method captures the subset of an ARC-56 method entry this
// package needs (name, args, returns). Any other fields are ignored.
type arc56Method struct {
	Name    string         `json:"name"`
	Args    []arc56Arg     `json:"args"`
	Returns arc56ReturnDef `json:"returns"`
}

type arc56Arg struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

type arc56ReturnDef struct {
	Type string `json:"type"`
}

type arc56Contract struct {
	Name       string          `json:"name"`
	Methods    []arc56Method   `json:"methods"`
	SourceInfo arc56SourceInfo `json:"sourceInfo"`
	ByteCode   struct {
		Approval []byte `json:"approval"`
	} `json:"byteCode"`
}

// arc56SourceInfo mirrors the subset of the ARC-56 `sourceInfo` block
// this package consumes — specifically the approval-program entries
// that map program-counter values to the assert/err message strings
// the contract was compiled from. This is what lets us turn an
// algod "logic eval error: ... pc=NNN" into a typed error: parse the
// PC out of the algod error string, look up the matching message,
// match against a known sentinel.
type arc56SourceInfo struct {
	Approval arc56ProgramSourceInfo `json:"approval"`
}

type arc56ProgramSourceInfo struct {
	SourceInfo []arc56SourceInfoEntry `json:"sourceInfo"`
}

type arc56SourceInfoEntry struct {
	PC           []uint64 `json:"pc"`
	ErrorMessage string   `json:"errorMessage"`
}

// Spec is the in-memory view of the embedded ARC-56 contract. Built
// once via sync.Once and exposed for read-only access.
type Spec struct {
	ContractName string
	Methods      map[string]abi.Method // keyed by method name

	// ApprovalProgram is the bytecode the embedded ARC-56 describes, which a
	// deployed app may not run: it is updated on its own schedule.
	ApprovalProgram []byte

	// approvalErrors maps, for each known approval program by its hex sha256,
	// program-counter values to the assert/err message strings the contract
	// was compiled from. Used by enrichSubmitError to convert algod's
	// stringly-typed "logic eval error pc=NNN" responses into typed
	// sentinels (errors.Is-able).
	approvalErrors map[string]map[uint64]string
}

// ApprovalErrorMessage returns the assert message raised at a program-counter
// value of program, an app's approval bytecode, or ("", false) for a program
// these bindings don't know or a PC with no message. The program decides,
// because the same PC raises another assert in another version. Read-only.
func (s *Spec) ApprovalErrorMessage(program []byte, pc uint64) (string, bool) {
	if s == nil {
		return "", false
	}
	msg, ok := s.approvalErrors[programHash(program)][pc]
	return msg, ok
}

func programHash(program []byte) string {
	sum := sha256.Sum256(program)
	return hex.EncodeToString(sum[:])
}

// ApprovalErrorMessages returns every distinct assert message a known approval
// program can emit, sorted. It exists so a caller classifying
// reverts can test its classifier against the WHOLE contract rather than a
// hand-picked sample — the difference between "these strings don't
// over-match" and "nothing else over-matches", which is the only version that
// survives the contract growing a new assert. Order is stable so a failure
// names the same message on every run. Read-only.
func (s *Spec) ApprovalErrorMessages() []string {
	if s == nil {
		return nil
	}
	var out []string
	for _, byPC := range s.approvalErrors {
		out = slices.AppendSeq(out, maps.Values(byPC))
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// Cached parse result. sync.Once guards initialization so concurrent
// first-callers (proxy + node both hit GetSpec from goroutines under
// load) don't race on assignment.
var (
	specOnce sync.Once
	spec     *Spec
	specErr  error
)

// loadSpec parses ZeroSignalEscrowARC56 and builds the Methods map.
func loadSpec() (*Spec, error) {
	var raw arc56Contract
	if err := json.Unmarshal(ZeroSignalEscrowARC56, &raw); err != nil {
		return nil, fmt.Errorf("escrow: parse ARC-56 JSON: %w", err)
	}
	var others []programErrors
	if err := json.Unmarshal(approvalErrorsJSON, &others); err != nil {
		return nil, fmt.Errorf("escrow: parse approval_errors.json: %w", err)
	}
	s := &Spec{
		ContractName:    raw.Name,
		Methods:         make(map[string]abi.Method, len(raw.Methods)),
		ApprovalProgram: raw.ByteCode.Approval,
		approvalErrors:  make(map[string]map[uint64]string, len(others)+1),
	}
	for _, m := range raw.Methods {
		sig := methodSignature(m)
		method, err := abi.MethodFromSignature(sig)
		if err != nil {
			return nil, fmt.Errorf("escrow: method %q signature %q: %w", m.Name, sig, err)
		}
		s.Methods[m.Name] = method
	}
	// Flatten the approval-program sourceInfo entries into a PC →
	// message map. ARC-56 emits one entry per source assert with all
	// the PCs that share the same message; expand so callers can do
	// O(1) lookups on the PC algod hands them back.
	embedded := make(map[uint64]string)
	for _, e := range raw.SourceInfo.Approval.SourceInfo {
		if e.ErrorMessage == "" {
			continue
		}
		for _, pc := range e.PC {
			embedded[pc] = e.ErrorMessage
		}
	}
	for _, p := range others {
		byPC := make(map[uint64]string)
		for msg, pcs := range p.Errors {
			for _, pc := range pcs {
				byPC[pc] = msg
			}
		}
		s.approvalErrors[p.Program] = byPC
	}
	s.approvalErrors[programHash(s.ApprovalProgram)] = embedded
	return s, nil
}

// methodSignature renders an ARC-56 method as its canonical ABI
// signature (e.g. "open(pay,byte[],address,address,uint64,...)"void").
// This is what abi.MethodFromSignature expects.
func methodSignature(m arc56Method) string {
	args := make([]string, 0, len(m.Args))
	for _, a := range m.Args {
		args = append(args, a.Type)
	}
	ret := m.Returns.Type
	if ret == "" {
		ret = "void"
	}
	return m.Name + "(" + strings.Join(args, ",") + ")" + ret
}

// GetSpec returns the parsed spec, initializing it on first call.
// Safe to call from multiple goroutines. Callers should not mutate
// the returned value.
func GetSpec() (*Spec, error) {
	specOnce.Do(func() {
		spec, specErr = loadSpec()
	})
	return spec, specErr
}

// MustSpec is GetSpec that panics on failure. Use only from init()
// contexts where a parse error must abort the binary.
func MustSpec() *Spec {
	s, err := GetSpec()
	if err != nil {
		panic(err)
	}
	return s
}

// MethodByName returns the abi.Method for the given contract method
// name, or an error if the name isn't in the embedded spec.
func MethodByName(name string) (abi.Method, error) {
	s, err := GetSpec()
	if err != nil {
		return abi.Method{}, err
	}
	m, ok := s.Methods[name]
	if !ok {
		return abi.Method{}, fmt.Errorf("escrow: unknown method %q", name)
	}
	return m, nil
}

// MethodSelector returns the 4-byte selector for the named contract
// method — the thing an app call's first ABI argument must equal.
func MethodSelector(name string) ([]byte, error) {
	m, err := MethodByName(name)
	if err != nil {
		return nil, err
	}
	return m.GetSelector(), nil
}
