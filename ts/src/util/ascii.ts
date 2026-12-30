/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The ONLY whitespace class anything in the attestation checks trims, and
 * naming it is the point — `String.prototype.trim` must not appear there.
 *
 * JS's `trim` uses its own WhiteSpace ∪ LineTerminator set; Go's
 * `strings.TrimSpace` uses `unicode.IsSpace`. The two DISAGREE, in both
 * directions: U+0085 (NEL) is space to Go and not to JS, U+FEFF (BOM) is space
 * to JS and not to Go. Borrowing either language's notion therefore builds a
 * verdict split into a byte-exact security gate — measured, not theorized. With
 * a `docker_compose_file` of exactly one U+0085 Go reported
 * `empty_docker_compose` and compose.ts accepted the document; with one U+FEFF
 * the two swapped. The same split moved the skeleton digest and flipped the
 * image-reference match.
 *
 * That matters most where it is cheapest to overlook: `empty_docker_compose` is
 * the ONLY rule guarding `docker_compose_file` while consumers ship
 * `enforceComposeSkeleton` false, and a vacuous compose is the shape that
 * module exists to refuse.
 *
 * ASCII-only, deliberately: YAML's own "empty line" is spaces and tabs, the
 * compose walk already refuses tabs in indentation, and every value compared (a
 * hex digest, an env name, an image reference) is ASCII by construction.
 * Anything exotic is then content — the fail-CLOSED direction, since it
 * survives the trim, fails to match, and is refused rather than accepted.
 *
 * Mirrors `trimASCII` in go/attest/compose.go byte for byte; change neither
 * alone.
 */
const ASCII_SPACE = /^[ \t\n\v\f\r]+|[ \t\n\v\f\r]+$/g

export function trimAscii(s: string): string {
    return s.replace(ASCII_SPACE, '')
}
