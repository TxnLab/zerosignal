/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

package inject

import (
	"encoding/json"
	"fmt"
)

// SetModel sets the top-level `model` of a request body to model. A payer runs
// it before sealing when it routes a request to a node that serves the model
// under another wire id: the node refuses a body whose model isn't the one its
// ticket names, and the admission tag commits to the body as rewritten.
//
// Non-JSON bodies and JSON whose top level isn't an object are returned
// unchanged, as is a body whose model is already model. The returned slice is
// a freshly-marshaled copy only when the body was modified.
func SetModel(body []byte, model string) ([]byte, error) {
	if len(body) == 0 {
		return body, nil
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(body, &obj); err != nil || obj == nil {
		return body, nil
	}
	want, err := json.Marshal(model)
	if err != nil {
		return nil, fmt.Errorf("marshal model: %w", err)
	}
	if cur, ok := obj["model"]; ok {
		var s string
		if json.Unmarshal(cur, &s) == nil && s == model {
			return body, nil
		}
	}
	obj["model"] = want
	out, err := json.Marshal(obj)
	if err != nil {
		return nil, fmt.Errorf("remarshal body: %w", err)
	}
	return out, nil
}
