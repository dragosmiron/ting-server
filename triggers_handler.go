package main

import (
	"encoding/json"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
)

type triggerRequest struct {
	Vars  map[string]json.RawMessage `json:"vars"`
	Clear json.RawMessage            `json:"clear"`
}

func (h *handler) trigger(w http.ResponseWriter, r *http.Request) {
	tok, ok := h.authenticate(r, false, false)
	if !ok {
		writeError(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	id := r.PathValue("id")
	trig, ok := h.policy.triggers[id]
	if !ok {
		writeError(w, "trigger not found", http.StatusNotFound)
		return
	}

	source, status, msg := resolveTokenSource(tok, trig.Source)
	if status != 0 {
		writeError(w, msg, status)
		return
	}

	// Decode body.
	vars := map[string]string{}
	clear := false
	bodyBytes, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		writeError(w, "invalid json", http.StatusBadRequest)
		return
	}
	trimmed := strings.TrimSpace(string(bodyBytes))
	if trimmed != "" {
		dec := json.NewDecoder(strings.NewReader(trimmed))
		dec.DisallowUnknownFields()
		dec.UseNumber()
		var req triggerRequest
		if err := dec.Decode(&req); err != nil {
			writeError(w, "invalid json", http.StatusBadRequest)
			return
		}
		if err := dec.Decode(&struct{}{}); err != io.EOF {
			writeError(w, "invalid json", http.StatusBadRequest)
			return
		}
		if len(req.Clear) > 0 {
			if strings.TrimSpace(string(req.Clear)) == "null" {
				writeError(w, "invalid clear", http.StatusBadRequest)
				return
			}
			if err := json.Unmarshal(req.Clear, &clear); err != nil {
				writeError(w, "invalid clear", http.StatusBadRequest)
				return
			}
		}
		if req.Vars != nil {
			for k, v := range req.Vars {
				s, ok := coerceTriggerVar(v)
				if !ok {
					writeError(w, "invalid vars", http.StatusBadRequest)
					return
				}
				vars[k] = s
			}
		}
	}

	alert := Alert{Priority: trig.Priority, Source: source}

	if clear {
		if !trig.HasDedupe {
			writeError(w, "missing dedupe_key", http.StatusBadRequest)
			return
		}
		rendered, missing := renderTemplate(trig.DedupeKey, vars)
		if len(missing) > 0 {
			writeError(w, "missing variables: "+strings.Join(missing, ", "), http.StatusBadRequest)
			return
		}
		if strings.TrimSpace(rendered) == "" {
			writeError(w, "empty dedupe_key", http.StatusBadRequest)
			return
		}
		alert.DedupeKey = rendered
		alert.Clear = true
	} else {
		title, m1 := renderTemplate(trig.Title, vars)
		body, m2 := renderTemplate(trig.Body, vars)
		urlv, m3 := renderTemplate(trig.URL, vars)
		image, m4 := renderTemplate(trig.Image, vars)
		dedupe, m5 := renderTemplate(trig.DedupeKey, vars)

		missingSet := make(map[string]bool)
		for _, ms := range [][]string{m1, m2, m3, m4, m5} {
			for _, m := range ms {
				missingSet[m] = true
			}
		}
		if len(missingSet) > 0 {
			names := make([]string, 0, len(missingSet))
			for n := range missingSet {
				names = append(names, n)
			}
			sort.Strings(names)
			writeError(w, "missing variables: "+strings.Join(names, ", "), http.StatusBadRequest)
			return
		}
		alert.Title = title
		alert.Body = body
		alert.URL = urlv
		alert.Image = image
		if trig.HasDedupe {
			alert.DedupeKey = dedupe
		}
	}

	status, msg = h.dispatchAlert(r.Context(), trig.Topic, alert, tok.label)
	if status != 0 {
		writeError(w, msg, status)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("{\"status\":\"sent\"}\n"))
}

func coerceTriggerVar(raw json.RawMessage) (string, bool) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "null" {
		return "", false
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s, true
	}
	var b bool
	if err := json.Unmarshal(raw, &b); err == nil {
		return strconv.FormatBool(b), true
	}
	var n json.Number
	if err := json.Unmarshal(raw, &n); err == nil {
		return n.String(), true
	}
	return "", false
}
