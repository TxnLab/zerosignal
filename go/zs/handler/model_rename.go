/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

package handler

import (
	"bytes"
	"encoding/json"
	"slices"
	"unicode/utf8"
)

// renameResponseModel rewrites the model a node names in one response body or
// stream frame from its own spelling (from) to the one the caller asked for
// (to). Unless zs.Config.SplitEquivalentModels, a request may be served by a
// node that spells the model differently, and a client that compares the response's
// model with its request's would otherwise read another model.
//
// It touches the top-level "model" (a chat completion, a chat chunk, a
// Responses body) and "response"."model" (the Responses stream events that
// carry the whole response), and only where the value is from. Anything else,
// non-JSON frames included, comes back as it went in. Only the value's bytes
// change, so a client matching the raw text sees the node's frame otherwise
// byte for byte, as the TS twin leaves it. It edits the caller's copy: the
// receipt's body_hash is computed over the node's bytes inside the SDK.
func renameResponseModel(data []byte, from, to string) []byte {
	// A frame that isn't valid UTF-8 passes unrenamed, as the TS twin, whose
	// text decode would otherwise replace its bad bytes, leaves it.
	if from == "" || from == to || !bytes.Contains(data, []byte(`"model"`)) || !utf8.Valid(data) {
		return data
	}
	out, ok := renameIn(data, from, to)
	if !ok {
		return data
	}
	return out
}

// renameIn renames obj's "model", and its "response" object's, splicing each
// new value into a copy of obj. False when obj isn't an object or nothing
// matched.
func renameIn(obj []byte, from, to string) ([]byte, bool) {
	var edits []splice
	if err := walkObject(obj, func(key string, start, end int) {
		val := obj[start:end]
		switch key {
		case "model":
			var cur string
			if json.Unmarshal(val, &cur) == nil && cur == from {
				edits = append(edits, splice{start, end, jsonString(to)})
			}
		case "response":
			if inner, ok := renameIn(val, from, to); ok {
				edits = append(edits, splice{start, end, inner})
			}
		}
	}); err != nil || len(edits) == 0 {
		return nil, false
	}
	// A repeated key is spliced at each occurrence; a reader takes one or the
	// other, and both now name the caller's model.
	out := slices.Clone(obj)
	for i := len(edits) - 1; i >= 0; i-- {
		e := edits[i]
		out = slices.Concat(out[:e.start], e.with, out[e.end:])
	}
	return out, true
}

// jsonString is s as JSON.stringify writes it: without json.Marshal's HTML
// escaping, so both SDKs answer with the same bytes.
func jsonString(s string) []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s)
	return bytes.TrimSuffix(b.Bytes(), []byte("\n"))
}

type splice struct {
	start, end int
	with       []byte
}

// walkObject calls visit with each top-level key of the JSON object data and
// the byte range of its value. An error when data is not one JSON object.
func walkObject(data []byte, visit func(key string, start, end int)) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return errNotObject
	}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		key, _ := tok.(string)
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return err
		}
		end := int(dec.InputOffset())
		visit(key, end-len(raw), end)
	}
	if _, err := dec.Token(); err != nil {
		return err
	}
	// Trailing bytes past the object mean it wasn't one value.
	if _, err := dec.Token(); err == nil {
		return errNotObject
	}
	return nil
}

var errNotObject = jsonError("not a JSON object")

type jsonError string

func (e jsonError) Error() string { return string(e) }
